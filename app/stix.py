"""Integración OpenCTI (exportación STIX 2.1) y CIRCL Vulnerability-Lookup en vivo."""
from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import datetime, timezone

import httpx

from . import config

STIX_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
VULN_LOOKUP_API = "https://vulnerability.circl.lu/api/vulnerability/{cve}"
VULN_LOOKUP_WEB = "https://vulnerability.circl.lu/vuln/{cve}"


def _stix_id(tipo: str, clave: str) -> str:
    return f"{tipo}--{uuid.uuid5(STIX_NS, f'seguridad-abierta:{tipo}:{clave}')}"


def _iso_stix(fecha: str | None) -> str:
    if not fecha:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if "T" in fecha:
        return fecha.split("+")[0].rstrip("Z") + "Z"
    return f"{fecha[:10]}T00:00:00Z"


def exportar_stix_bundle(conn: sqlite3.Connection, limite: int = 100) -> dict:
    """Genera un Bundle STIX 2.1 listo para importar en OpenCTI o MISP."""
    ahora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    identidad_id = _stix_id("identity", "portal-seguridad-abierto")
    objetos: list[dict] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identidad_id,
            "created": "2026-12-25T00:00:00Z",
            "modified": ahora,
            "name": "Portal Abierto de Ciberseguridad (Seguridad Abierta)",
            "identity_class": "organization",
        }
    ]

    eventos = conn.execute(
        """SELECT * FROM eventos
           WHERE publicado=1 AND cve IS NOT NULL AND nivel IN ('ACTUAR_HOY', 'ACTUALIZAR_PRONTO')
           ORDER BY fecha_deteccion DESC LIMIT ?""",
        (limite,),
    ).fetchall()

    for e in eventos:
        cve = e["cve"]
        vid = _stix_id("vulnerability", cve)
        refs = [
            {"source_name": "cve", "external_id": cve, "url": config.NVD_DETALLE_URL.format(cve=cve)},
            {"source_name": "vulnerability-lookup", "external_id": cve, "url": VULN_LOOKUP_WEB.format(cve=cve)},
            {"source_name": e["origen"], "url": e["fuente_oficial_url"]},
        ]
        extras = []
        if e["cvss"] is not None:
            extras.append(f"CVSS {e['cvss']:.1f}")
        if e["epss"] is not None:
            extras.append(f"EPSS {e['epss'] * 100:.1f}%")
        desc = e["que_paso"] + (f" ({', '.join(extras)})" if extras else "")
        objetos.append({
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vid,
            "created": _iso_stix(e["fecha_deteccion"]),
            "modified": _iso_stix(e["actualizado_en"]),
            "created_by_ref": identidad_id,
            "name": cve,
            "description": desc,
            "labels": [e["nivel"].lower(), e["categoria"], e["origen"]],
            "external_references": refs,
        })

    # Grupos ransomware activos desde Ransomware.live como threat-actor
    grupos = conn.execute(
        "SELECT grupo, COUNT(*) c, MAX(fecha_ataque) ultima FROM brechas_deepweb GROUP BY grupo ORDER BY c DESC LIMIT 20"
    ).fetchall()
    for g in grupos:
        objetos.append({
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": _stix_id("threat-actor", g["grupo"].lower()),
            "created": _iso_stix(g["ultima"]),
            "modified": ahora,
            "created_by_ref": identidad_id,
            "name": g["grupo"],
            "description": f"Grupo ransomware con {g['c']} reclamo(s) recientes registrados por Ransomware.live.",
            "threat_actor_types": ["crime-syndicate"],
            "external_references": [{"source_name": "ransomware.live", "url": "https://www.ransomware.live/"}],
        })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objetos,
    }


def consultar_cve_enriquecido(conn: sqlite3.Connection, cve: str, client: httpx.Client | None = None) -> dict:
    """Combina registro local (KEV/EUVD/EPSS) con consulta en vivo a CIRCL Vulnerability-Lookup."""
    cve_norm = cve.strip().upper()
    if not CVE_RE.match(cve_norm):
        raise ValueError("Formato de CVE inválido (ej. CVE-2024-3094).")

    local_row = conn.execute(
        "SELECT id_evento, origen, titulo, nivel, categoria, cvss, epss, fecha_deteccion, fuente_oficial_url "
        "FROM eventos WHERE cve=? AND publicado=1 LIMIT 1",
        (cve_norm,),
    ).fetchone()
    local = dict(local_row) if local_row else None

    remoto: dict | None = None
    propio = client is None
    client = client or httpx.Client(timeout=10.0, headers={"User-Agent": config.USER_AGENT}, follow_redirects=True)
    try:
        r = client.get(VULN_LOOKUP_API.format(cve=cve_norm))
        if r.status_code == 200:
            data = r.json()
            cna = (data.get("containers") or {}).get("cna") or {}
            descs = cna.get("descriptions") or []
            desc = next((d.get("value") for d in descs if d.get("lang", "").startswith("en")), None)
            remoto = {
                "fuente": "CIRCL Vulnerability-Lookup",
                "url": VULN_LOOKUP_WEB.format(cve=cve_norm),
                "estado": (data.get("cveMetadata") or {}).get("state"),
                "titulo": cna.get("title"),
                "descripcion": (desc[:400] + "…") if desc and len(desc) > 400 else desc,
            }
    except Exception:
        remoto = None
    finally:
        if propio:
            client.close()

    return {
        "cve": cve_norm,
        "en_portal": local is not None,
        "local": local,
        "vulnerability_lookup": remoto,
        "enlaces": {
            "vulnerability_lookup": VULN_LOOKUP_WEB.format(cve=cve_norm),
            "nvd": config.NVD_DETALLE_URL.format(cve=cve_norm),
        },
    }
