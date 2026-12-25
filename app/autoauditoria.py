"""Módulo de autoauditoría segura y sin almacenamiento de secretos:
1. Proxy k-anonymity para HIBP Pwned Passwords (solo recibe prefijo SHA-1 de 5 hex).
2. Auditoría en vivo de dependencias (requirements.txt, package.json, go.mod) contra OSV.dev.
3. Búsqueda de exposición de dominio/servicio en brechas confirmadas (HIBP) y monitor Deep Web (Ransomware.live).
"""
from __future__ import annotations

import json
import re
import sqlite3

import httpx

from . import config

HEX5_RE = re.compile(r"^[0-9A-Fa-f]{5}$")
REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)")
GOMOD_RE = re.compile(r"^\s*([a-zA-Z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9][^\s]*)$")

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

    # Deduplicar manteniendo orden y limitar tamaño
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
