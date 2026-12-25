"""Módulo de autoauditoría segura y sin almacenamiento de secretos:
1. Proxy k-anonymity para HIBP Pwned Passwords (solo recibe prefijo SHA-1 de 5 hex).
2. Auditoría en vivo de dependencias (requirements.txt, package.json, go.mod) contra OSV.dev.
3. Búsqueda de exposición de dominio/servicio en brechas confirmadas (HIBP) y monitor Deep Web (Ransomware.live).
4. Inspector pasivo de cabeceras de seguridad HTTP/TLS (OWASP Secure Headers) con protección anti-SSRF.
5. Revisor pasivo de correo del dominio (SPF y DMARC) vía DNS-over-HTTPS.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import sqlite3
from urllib.parse import urlparse

import httpx

from . import config

HEX5_RE = re.compile(r"^[0-9A-Fa-f]{5}$")
REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)")
GOMOD_RE = re.compile(r"^\s*([a-zA-Z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9][^\s]*)$")
DOMINIO_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

MAX_PAQUETES = 80


def consultar_pwned_range(prefix: str, client: httpx.Client | None = None) -> str:
    """Consulta HIBP Pwned Passwords por prefijo SHA-1 de 5 caracteres (k-anonymity)."""
    if not HEX5_RE.match(prefix):
        raise ValueError("El prefijo debe tener exactamente 5 caracteres hexadecimales.")
    pref = prefix.upper()
    propio = client is None
    client = client or httpx.Client(timeout=config.HTTP_TIMEOUT, headers={
        "User-Agent": config.USER_AGENT,
        "Add-Padding": "true",
    })
    try:
        r = client.get(config.HIBP_PWNED_PW_URL.format(prefix=pref))
        r.raise_for_status()
        return r.text
    finally:
        if propio:
            client.close()


def parsear_manifiesto(formato: str, contenido: str) -> list[dict]:
    """Extrae lista de {'ecosystem', 'name', 'version'} desde requirements.txt, package.json o go.mod."""
    paquetes: list[dict] = []
    if formato == "requirements":
        for linea in contenido.splitlines():
            linea = linea.split("#", 1)[0].strip()
            if not linea or linea.startswith("-"):
                continue
            m = REQ_RE.match(linea)
            if m:
                paquetes.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(2)})
    elif formato == "package_json":
        try:
            data = json.loads(contenido)
        except json.JSONDecodeError as exc:
            raise ValueError("El contenido no es un package.json válido.") from exc
        for bloque in ("dependencies", "devDependencies"):
            deps = data.get(bloque) or {}
            if not isinstance(deps, dict):
                continue
            for nombre, ver in deps.items():
                if not isinstance(ver, str):
                    continue
                limpia = re.sub(r"^[\^~>=<=\s]+", "", ver.strip())
                if re.match(r"^\d+\.\d+", limpia):
                    paquetes.append({"ecosystem": "npm", "name": nombre, "version": limpia})
    elif formato == "go_mod":
        for linea in contenido.splitlines():
            linea = linea.split("//", 1)[0].strip()
            if linea.startswith(("module ", "go ", "require (", ")", "replace ")):
                continue
            linea = re.sub(r"^require\s+", "", linea)
            m = GOMOD_RE.match(linea)
            if m:
                paquetes.append({"ecosystem": "Go", "name": m.group(1), "version": m.group(2)})
    else:
        raise ValueError("Formato no soportado. Usá requirements, package_json o go_mod.")

    vistos: set[tuple[str, str, str]] = set()
    unicos: list[dict] = []
    for p in paquetes:
        k = (p["ecosystem"], p["name"], p["version"])
        if k not in vistos:
            vistos.add(k)
            unicos.append(p)
        if len(unicos) >= MAX_PAQUETES:
            break
    return unicos


def auditar_dependencias_osv(paquetes: list[dict], client: httpx.Client | None = None) -> list[dict]:
    """Consulta OSV.dev /v1/querybatch y devuelve solo paquetes con vulnerabilidades detectadas."""
    if not paquetes:
        return []
    queries = [
        {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
        for p in paquetes[:MAX_PAQUETES]
    ]
    propio = client is None
    client = client or httpx.Client(timeout=config.HTTP_TIMEOUT, headers={"User-Agent": config.USER_AGENT})
    try:
        r = client.post(config.OSV_QUERYBATCH_URL, json={"queries": queries})
        r.raise_for_status()
        results = r.json().get("results") or []
    finally:
        if propio:
            client.close()

    hallazgos: list[dict] = []
    for p, res in zip(paquetes, results):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        ids = [v.get("id") for v in vulns if v.get("id")]
        hallazgos.append({
            "ecosystem": p["ecosystem"],
            "name": p["name"],
            "version": p["version"],
            "cantidad": len(ids),
            "ids": ids[:10],
            "url_osv": f"https://osv.dev/vulnerability/{ids[0]}" if ids else "https://osv.dev/",
        })
    return hallazgos


def buscar_exposicion_brechas(conn: sqlite3.Connection, consulta: str) -> dict:
    """Busca un dominio o nombre de organización en brechas HIBP confirmadas y en el monitor Deep Web."""
    q = consulta.strip().lower()
    if len(q) < 2:
        return {"consulta": q, "hibp": [], "deepweb": []}
    patron = f"%{q}%"
    hibp = [dict(r) for r in conn.execute(
        """SELECT id_evento, titulo, proveedor, producto, fecha_deteccion, nivel, que_paso, fuente_oficial_url
           FROM eventos
           WHERE publicado=1 AND origen='hibp'
             AND (LOWER(titulo) LIKE ? OR LOWER(COALESCE(proveedor,'')) LIKE ? OR LOWER(COALESCE(producto,'')) LIKE ?)
           ORDER BY fecha_deteccion DESC LIMIT 25""",
        (patron, patron, patron),
    ).fetchall()]
    deepweb = [dict(r) for r in conn.execute(
        """SELECT * FROM brechas_deepweb
           WHERE LOWER(victima) LIKE ? OR LOWER(COALESCE(dominio,'')) LIKE ? OR LOWER(grupo) LIKE ?
           ORDER BY fecha_deteccion DESC LIMIT 25""",
        (patron, patron, patron),
    ).fetchall()]
    return {"consulta": q, "hibp": hibp, "deepweb": deepweb}


# ------------------------------------------------------------------ Inspector pasivo de cabeceras HTTP
CABECERAS_OWASP: tuple[tuple[str, str, int, str], ...] = (
    ("strict-transport-security", "HSTS", 25,
     "Agregá Strict-Transport-Security: max-age=31536000; includeSubDomains para forzar HTTPS."),
    ("content-security-policy", "CSP", 25,
     "Definí Content-Security-Policy para mitigar XSS e inyección de scripts."),
    ("x-content-type-options", "X-Content-Type-Options", 15,
     "Agregá X-Content-Type-Options: nosniff para evitar MIME sniffing."),
    ("x-frame-options", "X-Frame-Options", 15,
     "Agregá X-Frame-Options: DENY (o frame-ancestors en CSP) contra clickjacking."),
    ("referrer-policy", "Referrer-Policy", 10,
     "Agregá Referrer-Policy: strict-origin-when-cross-origin para limitar fuga de URLs."),
    ("permissions-policy", "Permissions-Policy", 10,
     "Agregá Permissions-Policy para restringir cámara, micrófono o geolocalización no usados."),
)


def validar_host_publico(host: str) -> str:
    """Protección anti-SSRF: solo permite nombres de dominio públicos que resuelven a IPs globales."""
    h = host.strip().lower().rstrip(".")
    if not DOMINIO_RE.match(h):
        raise ValueError("Ingresá un nombre de dominio válido (ej. mi-sitio.com).")
    try:
        infos = socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"No se pudo resolver el dominio '{h}'.") from exc
    if not infos:
        raise ValueError(f"Sin direcciones IP para '{h}'.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError("Por seguridad, solo se permiten dominios públicos en Internet.")
    return h


def _nota_desde_puntaje(puntos: int) -> str:
    if puntos >= 90:
        return "A+"
    if puntos >= 80:
        return "A"
    if puntos >= 65:
        return "B"
    if puntos >= 50:
        return "C"
    if puntos >= 30:
        return "D"
    return "F"


def auditar_cabeceras_http(destino: str, client: httpx.Client | None = None,
                           validar_dns: bool = True) -> dict:
    """Realiza una única consulta pasiva HTTPS y evalúa cabeceras OWASP."""
    crudo = destino.strip()
    if "://" not in crudo:
        crudo = "https://" + crudo
    p = urlparse(crudo)
    if p.scheme != "https" or not p.hostname:
        raise ValueError("Solo se permiten URLs públicas https://.")
    host = validar_host_publico(p.hostname) if validar_dns else p.hostname.lower()
    url = f"https://{host}{p.path or '/'}"

    propio = client is None
    client = client or httpx.Client(timeout=10.0, headers={"User-Agent": config.USER_AGENT}, follow_redirects=False)
    try:
        r = client.get(url)
    finally:
        if propio:
            client.close()

    headers_lower = {k.lower(): v for k, v in r.headers.items()}
    resultados = []
    puntos = 0
    for clave, nombre, peso, recomendacion in CABECERAS_OWASP:
        valor = headers_lower.get(clave)
        presente = bool(valor)
        if presente:
            puntos += peso
        resultados.append({
            "cabecera": nombre,
            "presente": presente,
            "valor": (valor[:180] + "…") if valor and len(valor) > 180 else (valor or ""),
            "recomendacion": "" if presente else recomendacion,
        })

    return {
        "url": url,
        "status_code": r.status_code,
        "puntaje": puntos,
        "nota": _nota_desde_puntaje(puntos),
        "cabeceras": resultados,
        "fuente": "OWASP Secure Headers Project (https://owasp.org/www-project-secure-headers/)",
    }


# ------------------------------------------------------------------ Revisor pasivo SPF / DMARC (DoH)
def _txt_doh(client: httpx.Client, nombre: str) -> list[str]:
    r = client.get(config.DNS_DOH_URL, params={"name": nombre, "type": "TXT"})
    r.raise_for_status()
    data = r.json()
    txts = []
    for ans in data.get("Answer") or []:
        if ans.get("type") == 16 and ans.get("data"):
            # Quita comillas externas de registros TXT divididos
            txts.append(str(ans["data"]).replace('" "', "").strip('"'))
    return txts


def auditar_correo_dominio(dominio: str, client: httpx.Client | None = None) -> dict:
    """Evalúa registros SPF y DMARC de un dominio vía DNS-over-HTTPS (consulta 100 % pasiva)."""
    d = dominio.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].rstrip(".")
    if not DOMINIO_RE.match(d):
        raise ValueError("Ingresá un dominio válido (ej. mi-empresa.com).")

    propio = client is None
    client = client or httpx.Client(timeout=10.0, headers={"User-Agent": config.USER_AGENT})
    try:
        raiz_txt = _txt_doh(client, d)
        dmarc_txt = _txt_doh(client, f"_dmarc.{d}")
    finally:
        if propio:
            client.close()

    spf = next((t for t in raiz_txt if t.lower().startswith("v=spf1")), "")
    dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), "")

    puntos = 0
    if not spf:
        spf_estado, spf_tip = "ausente", f"Publicá un registro TXT en {d}: v=spf1 include:<tu-proveedor> -all"
    elif "-all" in spf.lower():
        spf_estado, spf_tip, puntos = "fuerte", "SPF estricto (-all) configurado.", puntos + 50
    elif "~all" in spf.lower():
        spf_estado, spf_tip, puntos = "parcial", "SPF en modo suave (~all). Considerá migrar a -all tras validar remitentes.", puntos + 35
    else:
        spf_estado, spf_tip, puntos = "debil", "SPF demasiado permisivo. Evitá +all o ?all y usá -all o ~all.", puntos + 15

    dmarc_l = dmarc.lower()
    if not dmarc:
        dmarc_estado, dmarc_tip = "ausente", f"Publicá TXT en _dmarc.{d}: v=DMARC1; p=quarantine; rua=mailto:seguridad@{d}"
    elif "p=reject" in dmarc_l:
        dmarc_estado, dmarc_tip, puntos = "fuerte", "DMARC en modo bloqueo (p=reject): máxima protección anti-suplantación.", puntos + 50
    elif "p=quarantine" in dmarc_l:
        dmarc_estado, dmarc_tip, puntos = "bueno", "DMARC en cuarentena (p=quarantine): buena protección; podés endurecer a p=reject.", puntos + 40
    else:
        dmarc_estado, dmarc_tip, puntos = "monitoreo", "DMARC solo monitorea (p=none): no bloquea correos falsificados todavía.", puntos + 20

    return {
        "dominio": d,
        "puntaje": puntos,
        "nota": _nota_desde_puntaje(puntos),
        "spf": {"estado": spf_estado, "registro": spf, "recomendacion": spf_tip},
        "dmarc": {"estado": dmarc_estado, "registro": dmarc, "recomendacion": dmarc_tip},
        "fuente": "RFC 7208 (SPF) · RFC 7489 (DMARC) · Google Public DNS DoH (https://dns.google/)",
    }
