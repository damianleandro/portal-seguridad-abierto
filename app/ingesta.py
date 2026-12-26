"""Ingesta de fuentes primarias y monitoreo de brechas/deep web:
- CISA KEV + FIRST EPSS
- ENISA EUVD (vulnerabilidades explotadas en UE + enriquecimiento CVSS)
- Have I Been Pwned (brechas de datos confirmadas)
- Ransomware.live v2 (monitor de sitios de extorsión / deep web CTI)
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from datetime import datetime, timezone
from typing import Iterable

import httpx

from . import config
from .clasificacion import calcular_nivel, detectar_categoria, detectar_pais
from .fichas import ficha_euvd, ficha_hibp, ficha_kev, url_segura

log = logging.getLogger(__name__)

EPSS_LOTE = 100
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
HIBP_MAX_RECIENTES = 120


def ahora_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _cliente() -> httpx.Client:
    return httpx.Client(timeout=config.HTTP_TIMEOUT, headers={"User-Agent": config.USER_AGENT},
                        follow_redirects=True)


def _fecha_iso_desde_euvd(texto: str | None) -> str:
    if not texto:
        return ahora_iso()[:10]
    for fmt in ("%b %d, %Y, %I:%M:%S %p", "%Y-%m-%d"):
        try:
            return datetime.strptime(texto.strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return ahora_iso()[:10]


# ------------------------------------------------------------------ CISA KEV + EPSS
def descargar_kev(client: httpx.Client) -> dict:
    r = client.get(config.KEV_URL)
    r.raise_for_status()
    data = r.json()
    if "vulnerabilities" not in data:
        raise ValueError("Respuesta KEV inesperada: falta 'vulnerabilities'")
    return data


def descargar_epss(client: httpx.Client, cves: Iterable[str]) -> dict[str, dict]:
    """Consulta EPSS por lotes. Devuelve {cve: {"epss": float, "percentil": float, "fecha": str}}."""
    lista = sorted(set(cves))
    resultado: dict[str, dict] = {}
    for i in range(0, len(lista), EPSS_LOTE):
        lote = lista[i:i + EPSS_LOTE]
        r = client.get(config.EPSS_API_URL, params={"cve": ",".join(lote), "limit": EPSS_LOTE})
        r.raise_for_status()
        for fila in r.json().get("data", []):
            try:
                resultado[fila["cve"]] = {
                    "epss": float(fila["epss"]),
                    "percentil": float(fila["percentile"]),
                    "fecha": fila.get("date"),
                }
            except (KeyError, TypeError, ValueError):
                log.warning("Fila EPSS inválida: %r", fila)
    return resultado


def guardar_kev(conn: sqlite3.Connection, kev: dict, epss: dict[str, dict]) -> int:
    """Inserta/actualiza eventos a partir del catálogo KEV. Devuelve cantidad procesada."""
    ts = ahora_iso()
    n = 0
    for v in kev.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").strip()
        if not cve.startswith("CVE-"):
            continue
        proveedor = v.get("vendorProject") or ""
        producto = v.get("product") or ""
        cat = detectar_categoria(proveedor, producto)
        e = epss.get(cve, {})
        nivel = calcular_nivel(explotacion_activa="sí", categoria=cat.clave, epss=e.get("epss"))
        f = ficha_kev(v, cat.clave, cat.masiva)
        conn.execute(
            """
            INSERT INTO eventos (
                id_evento, origen, cve, titulo, proveedor, producto, categoria, tecnologias_afectadas,
                descripcion_tecnica, accion_fuente, fecha_deteccion, fecha_limite, ransomware,
                explotacion_activa, estado_verificacion, epss, epss_percentil, epss_fecha, nivel,
                fuente_oficial_url, referencias, que_paso, te_afecta, que_hacer, publicado,
                creado_en, actualizado_en
            ) VALUES (?, 'kev', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sí', 'explotacion_confirmada',
                      ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(id_evento) DO UPDATE SET
                titulo=excluded.titulo, proveedor=excluded.proveedor, producto=excluded.producto,
                categoria=excluded.categoria, tecnologias_afectadas=excluded.tecnologias_afectadas,
                descripcion_tecnica=excluded.descripcion_tecnica, accion_fuente=excluded.accion_fuente,
                fecha_deteccion=excluded.fecha_deteccion, fecha_limite=excluded.fecha_limite,
                ransomware=excluded.ransomware, epss=excluded.epss, epss_percentil=excluded.epss_percentil,
                epss_fecha=excluded.epss_fecha, nivel=excluded.nivel, referencias=excluded.referencias,
                que_paso=excluded.que_paso, te_afecta=excluded.te_afecta, que_hacer=excluded.que_hacer,
                actualizado_en=excluded.actualizado_en
            """,
            (
                f"kev-{cve}", cve, f["titulo"], proveedor, producto, cat.clave, f"{proveedor} {producto}".strip(),
                v.get("shortDescription"), v.get("requiredAction"), v.get("dateAdded") or ts[:10],
                v.get("dueDate"), int(f["ransomware"]), e.get("epss"), e.get("percentil"), e.get("fecha"),
                nivel, f["fuente_oficial_url"], json.dumps(f["referencias"]), f["que_paso"],
                json.dumps(f["te_afecta"], ensure_ascii=False), json.dumps(f["que_hacer"], ensure_ascii=False),
                ts, ts,
            ),
        )
        n += 1
    return n


# ------------------------------------------------------------------ ENISA EUVD
def descargar_euvd(client: httpx.Client) -> list[dict]:
    r = client.get(config.EUVD_EXPLOITED_URL)
    r.raise_for_status()
    data = r.json()
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return data["items"]
    return []


def guardar_euvd(conn: sqlite3.Connection, items: list[dict]) -> dict:
    """Enriquece CVSS de CVEs ya presentes en KEV e inserta vulnerabilidades explotadas exclusivas de EUVD."""
    ts = ahora_iso()
    enriquecidos = nuevos = 0
    for it in items:
        euvd_id = (it.get("id") or "").strip()
        if not euvd_id:
            continue
        aliases = it.get("aliases") or ""
        m = CVE_RE.search(aliases)
        cve = m.group(0) if m else None
        cvss = it.get("baseScore")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None

        if cve:
            cur = conn.execute(
                "UPDATE eventos SET cvss=COALESCE(?, cvss), actualizado_en=? WHERE cve=? AND origen='kev'",
                (cvss, ts, cve),
            )
            if cur.rowcount > 0:
                enriquecidos += cur.rowcount
                continue

        proveedores = [
            (v.get("vendor") or {}).get("name", "").strip()
            for v in (it.get("enisaIdVendor") or [])
            if isinstance(v, dict)
        ]
        productos = [
            (p.get("product") or {}).get("name", "").strip()
            for p in (it.get("enisaIdProduct") or [])
            if isinstance(p, dict)
        ]
        proveedor = next((p for p in proveedores if p and p.lower() != "n/a"), "")
        producto = next((p for p in productos if p and p.lower() != "n/a"), "")
        cat = detectar_categoria(proveedor, producto, it.get("description"))
        epss_val = it.get("epss")
        try:
            epss_val = float(epss_val) / 100.0 if epss_val is not None and float(epss_val) > 1.0 else (
                float(epss_val) if epss_val is not None else None
            )
        except (TypeError, ValueError):
            epss_val = None
        nivel = calcular_nivel(explotacion_activa="sí", categoria=cat.clave, cvss=cvss, epss=epss_val)
        f = ficha_euvd(it, proveedor, producto, cve, cat.clave, cat.masiva)
        fecha = _fecha_iso_desde_euvd(it.get("exploitedSince") or it.get("datePublished"))

        conn.execute(
            """
            INSERT INTO eventos (
                id_evento, origen, cve, titulo, proveedor, producto, categoria, tecnologias_afectadas,
                descripcion_tecnica, fecha_deteccion, ransomware, explotacion_activa, estado_verificacion,
                cvss, epss, nivel, pais, fuente_oficial_url, referencias, que_paso, te_afecta, que_hacer,
                publicado, creado_en, actualizado_en
            ) VALUES (?, 'euvd', ?, ?, ?, ?, ?, ?, ?, ?, 0, 'sí', 'explotacion_confirmada',
                      ?, ?, ?, 'EU', ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(id_evento) DO UPDATE SET
                cvss=excluded.cvss, epss=excluded.epss, nivel=excluded.nivel, pais=excluded.pais,
                descripcion_tecnica=excluded.descripcion_tecnica, actualizado_en=excluded.actualizado_en
            """,
            (
                f"euvd-{euvd_id}", cve, f["titulo"], proveedor, producto, cat.clave,
                f"{proveedor} {producto}".strip() or euvd_id, it.get("description"), fecha,
                cvss, epss_val, nivel, f["fuente_oficial_url"], json.dumps(f["referencias"]),
                f["que_paso"], json.dumps(f["te_afecta"], ensure_ascii=False),
                json.dumps(f["que_hacer"], ensure_ascii=False), ts, ts,
            ),
        )
        nuevos += 1
    return {"enriquecidos": enriquecidos, "nuevos": nuevos}


# ------------------------------------------------------------------ HIBP Public Breaches
def descargar_hibp(client: httpx.Client) -> list[dict]:
    r = client.get(config.HIBP_BREACHES_URL)
    r.raise_for_status()
    data = r.json()
    return data if isinstance(data, list) else []


def guardar_hibp(conn: sqlite3.Connection, breaches: list[dict], limite: int | None = None) -> int:
    """Guarda todas las brechas confirmadas (verificadas, no spam/fabricadas) como fichas de impacto cotidiano."""
    verificadas = [
        b for b in breaches
        if b.get("IsVerified") and not b.get("IsFabricated") and not b.get("IsSpamList") and not b.get("IsRetired")
    ]
    verificadas.sort(key=lambda b: b.get("BreachDate") or "", reverse=True)
    seleccion = verificadas[:limite] if limite else verificadas
    ts = ahora_iso()
    n = 0
    for b in seleccion:
        slug = re.sub(r"[^a-zA-Z0-9_-]", "", str(b.get("Name") or ""))
        if not slug:
            continue
        f = ficha_hibp(b)
        cat = detectar_categoria(b.get("Title"), b.get("Domain"))
        pais = detectar_pais(b.get("Domain"), f"{b.get('Title', '')} {b.get('Description', '')}")
        if f["masiva_critica"]:
            nivel = "ACTUAR_HOY"
        elif f["grave"]:
            nivel = "ACTUALIZAR_PRONTO"
        else:
            nivel = "INFORMATIVO"
        from .fichas import DATOS_HIBP_ES
        cuentas = int(b.get("PwnCount") or 0)
        clases_es = [DATOS_HIBP_ES.get(c, c) for c in (b.get("DataClasses") or [])[:8]]
        fecha = (b.get("BreachDate") or ts[:10])[:10]
        conn.execute(
            """
            INSERT INTO eventos (
                id_evento, origen, cve, titulo, proveedor, producto, categoria, tecnologias_afectadas,
                fecha_deteccion, ransomware, explotacion_activa, estado_verificacion, nivel, pais,
                cuentas_expuestas, datos_comprometidos,
                fuente_oficial_url, referencias, que_paso, te_afecta, que_hacer, publicado,
                creado_en, actualizado_en
            ) VALUES (?, 'hibp', NULL, ?, ?, ?, ?, ?, ?, 0, 'no', 'brecha_confirmada', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(id_evento) DO UPDATE SET
                titulo=excluded.titulo, nivel=excluded.nivel, pais=excluded.pais,
                cuentas_expuestas=excluded.cuentas_expuestas, datos_comprometidos=excluded.datos_comprometidos,
                que_paso=excluded.que_paso, te_afecta=excluded.te_afecta, que_hacer=excluded.que_hacer,
                actualizado_en=excluded.actualizado_en
            """,
            (
                f"hibp-{slug}", f["titulo"], b.get("Title") or slug, b.get("Domain") or "",
                cat.clave, b.get("Domain") or b.get("Title") or slug, fecha, nivel, pais,
                cuentas, json.dumps(clases_es, ensure_ascii=False),
                f["fuente_oficial_url"], json.dumps(f["referencias"]), f["que_paso"],
                json.dumps(f["te_afecta"], ensure_ascii=False), json.dumps(f["que_hacer"], ensure_ascii=False),
                ts, ts,
            ),
        )
        n += 1
    return n


# ------------------------------------------------------------------ Ransomware.live (Deep Web CTI)
def descargar_ransomware_live(client: httpx.Client) -> list[dict]:
    r = client.get(config.RANSOMWARE_LIVE_URL)
    r.raise_for_status()
    data = r.json()
    return data if isinstance(data, list) else []


def guardar_ransomware_live(conn: sqlite3.Connection, victims: list[dict]) -> int:
    """Guarda publicaciones recientes de sitios de extorsión (dark web) reportadas por Ransomware.live."""
    ts = ahora_iso()
    n = 0
    for v in victims[:200]:
        victima = (v.get("victim") or "").strip()
        grupo = (v.get("group") or "").strip()
        if not victima or not grupo:
            continue
        ataque = (v.get("attackdate") or v.get("discovered") or ts)[:10]
        deteccion = (v.get("discovered") or v.get("attackdate") or ts)[:19]
        url = (v.get("url") or "").strip()
        if not url_segura(url):
            url = "https://www.ransomware.live/"
        clave = hashlib.sha256(f"ransomware.live|{grupo}|{victima}|{ataque}".encode()).hexdigest()[:20]
        conn.execute(
            """
            INSERT INTO brechas_deepweb (
                id_registro, fuente, victima, grupo, pais, sector, dominio,
                fecha_ataque, fecha_deteccion, resumen, url_referencia, actualizado_en
            ) VALUES (?, 'ransomware.live', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id_registro) DO UPDATE SET
                pais=excluded.pais, sector=excluded.sector, dominio=excluded.dominio,
                resumen=excluded.resumen, url_referencia=excluded.url_referencia,
                actualizado_en=excluded.actualizado_en
            """,
            (
                f"rw-{clave}", victima, grupo, (v.get("country") or "").upper() or None,
                (v.get("activity") or "").strip() or None, (v.get("domain") or "").strip() or None,
                ataque, deteccion, (v.get("description") or "").strip()[:500] or None, url, ts,
            ),
        )
        n += 1
    return n


# ------------------------------------------------------------------ Orquestador
def actualizar_feeds(conn: sqlite3.Connection, client: httpx.Client | None = None,
                     incluir_extra: bool = True) -> dict:
    """Descarga KEV + EPSS y (por defecto) ENISA EUVD, HIBP Breaches y Ransomware.live."""
    inicio = ahora_iso()
    cur = conn.execute("INSERT INTO ingestas (fuente, iniciado_en) VALUES ('multi-cti', ?)", (inicio,))
    ingesta_id = cur.lastrowid
    conn.commit()
    propio = client is None
    client = client or _cliente()
    partes: list[str] = []
    total = 0
    try:
        kev = descargar_kev(client)
        cves = [v["cveID"] for v in kev["vulnerabilities"] if v.get("cveID")]
        try:
            epss = descargar_epss(client, cves)
            detalle_epss = f"EPSS {len(epss)}"
        except httpx.HTTPError as exc:
            log.warning("No se pudo obtener EPSS: %s", exc)
            epss, detalle_epss = {}, "EPSS no disponible"
        n_kev = guardar_kev(conn, kev, epss)
        total += n_kev
        partes.append(f"KEV {kev.get('catalogVersion', '?')} ({n_kev}, {detalle_epss})")

        if incluir_extra:
            try:
                euvd = guardar_euvd(conn, descargar_euvd(client))
                total += euvd["nuevos"]
                partes.append(f"EUVD (+{euvd['nuevos']} / {euvd['enriquecidos']} CVSS)")
            except Exception as exc:
                log.warning("EUVD no disponible: %s", exc)
                partes.append("EUVD omitido")

            try:
                n_hibp = guardar_hibp(conn, descargar_hibp(client))
                total += n_hibp
                partes.append(f"HIBP ({n_hibp} brechas)")
            except Exception as exc:
                log.warning("HIBP no disponible: %s", exc)
                partes.append("HIBP omitido")

            try:
                n_rw = guardar_ransomware_live(conn, descargar_ransomware_live(client))
                total += n_rw
                partes.append(f"DeepWeb/Ransomware.live ({n_rw})")
            except Exception as exc:
                log.warning("Ransomware.live no disponible: %s", exc)
                partes.append("Ransomware.live omitido")

            try:
                from . import repos_sync
                r_gh = repos_sync.sincronizar_repos_github(conn)
                partes.append(f"GitHub ({r_gh['actualizados']}/{r_gh['total']} repos)")
            except Exception as exc:
                log.warning("Sincronización GitHub omitida: %s", exc)
                partes.append("GitHub omitido")

        detalle = " · ".join(partes)
        conn.execute("UPDATE ingestas SET finalizado_en=?, ok=1, procesados=?, detalle=? WHERE id=?",
                     (ahora_iso(), total, detalle, ingesta_id))
        conn.commit()
        return {"ok": True, "procesados": total, "detalle": detalle}
    except Exception as exc:
        conn.rollback()
        conn.execute("UPDATE ingestas SET finalizado_en=?, ok=0, detalle=? WHERE id=?",
                     (ahora_iso(), f"Error: {exc}", ingesta_id))
        conn.commit()
        log.exception("Falló la ingesta de fuentes")
        return {"ok": False, "procesados": 0, "detalle": f"Error: {exc}"}
    finally:
        if propio:
            client.close()
