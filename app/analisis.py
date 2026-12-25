"""Normalización de reportes de escáneres sobre activos propios/autorizados
(skill orquestar-analisis-seguridad).

El portal NO ejecuta escaneos activos: solo importa reportes JSON generados por el equipo
sobre activos registrados con su referencia de autorización.

Formatos soportados:
- osv-scanner  (`osv-scanner scan --format json ...`)
- Gitleaks     (`gitleaks detect --report-format json ...`)  -> el secreto NUNCA se almacena
- nuclei       (`nuclei -jsonl ...` o `-json-export`)
- Trivy        (`trivy fs/image --format json ...`)           -> secretos omitidos
- TruffleHog   (`trufflehog git --json ...`)                  -> el secreto NUNCA se almacena
- Semgrep      (`semgrep --json ...`)
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

HERRAMIENTAS = ("osv-scanner", "gitleaks", "nuclei", "trivy", "trufflehog", "semgrep", "sarif", "artex")
ESTADOS = ("nuevo", "en_revisión", "parcheado", "falso_positivo")
SEVERIDADES = ("CRÍTICA", "ALTA", "MEDIA", "BAJA", "DESCONOCIDA")


class ReporteInvalido(ValueError):
    pass


@dataclass
class Hallazgo:
    herramienta: str
    cve_o_regla: str
    severidad: str
    evidencia_resumida: str
    remediacion: str
    clave_dedupe: str


def _ahora() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def severidad_desde_cvss(valor) -> str:
    try:
        s = float(valor)
    except (TypeError, ValueError):
        return "DESCONOCIDA"
    if s >= 9.0:
        return "CRÍTICA"
    if s >= 7.0:
        return "ALTA"
    if s >= 4.0:
        return "MEDIA"
    if s > 0:
        return "BAJA"
    return "DESCONOCIDA"


_SEV_TEXTO = {
    "critical": "CRÍTICA", "high": "ALTA", "error": "ALTA",
    "medium": "MEDIA", "moderate": "MEDIA", "warning": "MEDIA",
    "low": "BAJA", "info": "BAJA", "informational": "BAJA",
}


def severidad_desde_texto(valor) -> str:
    return _SEV_TEXTO.get(str(valor or "").strip().lower(), "DESCONOCIDA")


def _recortar(texto: str, n: int = 300) -> str:
    texto = " ".join(str(texto).split())
    return texto if len(texto) <= n else texto[: n - 1] + "…"


# ---------------------------------------------------------------- osv-scanner
def parsear_osv(data: dict) -> list[Hallazgo]:
    if not isinstance(data, dict) or "results" not in data:
        raise ReporteInvalido("No parece un reporte JSON de osv-scanner (falta 'results').")
    hallazgos: list[Hallazgo] = []
    for res in data.get("results") or []:
        origen = (res.get("source") or {}).get("path", "")
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            nombre, version, eco = p.get("name", "?"), p.get("version", "?"), p.get("ecosystem", "?")
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            grupos = pkg.get("groups") or [{"ids": [vid], "max_severity": ""} for vid in vulns]
            for g in grupos:
                ids = g.get("ids") or []
                if not ids:
                    continue
                principal = next((i for i in ids if i.startswith("CVE-")), None)
                vuln = next((vulns[i] for i in ids if i in vulns), {})
                aliases = vuln.get("aliases") or []
                principal = principal or next((a for a in aliases if a.startswith("CVE-")), ids[0])
                sev = severidad_desde_cvss(g.get("max_severity"))
                if sev == "DESCONOCIDA":
                    sev = severidad_desde_texto((vuln.get("database_specific") or {}).get("severity"))
                fixed = sorted({
                    ev["fixed"]
                    for af in vuln.get("affected") or []
                    for rg in af.get("ranges") or []
                    for ev in rg.get("events") or []
                    if "fixed" in ev
                })
                remediacion = (f"Actualizar {nombre} a {', '.join(fixed)} o superior." if fixed
                               else f"Revisar aviso {ids[0]}: no hay versión corregida publicada; evaluar mitigación o reemplazo.")
                hallazgos.append(Hallazgo(
                    herramienta="osv-scanner",
                    cve_o_regla=principal,
                    severidad=sev,
                    evidencia_resumida=_recortar(
                        f"{eco}/{nombre}@{version} en {origen}: {vuln.get('summary') or ', '.join(ids)}"),
                    remediacion=remediacion,
                    clave_dedupe=f"{origen}|{eco}|{nombre}|{version}|{'/'.join(sorted(ids))}",
                ))
    return hallazgos


# ---------------------------------------------------------------- Gitleaks
def parsear_gitleaks(data: list) -> list[Hallazgo]:
    if not isinstance(data, list):
        raise ReporteInvalido("No parece un reporte JSON de Gitleaks (se esperaba una lista).")
    hallazgos: list[Hallazgo] = []
    for f in data:
        if not isinstance(f, dict) or "RuleID" not in f:
            raise ReporteInvalido("Entrada de Gitleaks sin 'RuleID'.")
        commit = (f.get("Commit") or "")[:10]
        archivo, linea = f.get("File", "?"), f.get("StartLine", "?")
        hallazgos.append(Hallazgo(
            herramienta="gitleaks",
            cve_o_regla=f["RuleID"],
            severidad="ALTA",
            evidencia_resumida=_recortar(
                f"Posible credencial ({f.get('Description') or f['RuleID']}) en {archivo}:{linea}"
                + (f" (commit {commit})" if commit else "") + ". Valor omitido por seguridad."),
            remediacion=("Revocar/rotar la credencial en el proveedor, eliminarla del historial "
                         "(git filter-repo) y moverla a variables de entorno o un gestor de secretos."),
            clave_dedupe=f.get("Fingerprint") or f"{archivo}|{linea}|{f['RuleID']}|{commit}",
        ))
    return hallazgos


# ---------------------------------------------------------------- nuclei
def parsear_nuclei(contenido: str | list) -> list[Hallazgo]:
    if isinstance(contenido, list):
        filas = contenido
    else:
        filas = []
        for n, linea in enumerate(contenido.splitlines(), 1):
            if linea.strip():
                try:
                    filas.append(json.loads(linea))
                except json.JSONDecodeError as exc:
                    raise ReporteInvalido(f"Línea {n} de nuclei no es JSON válido.") from exc
    hallazgos: list[Hallazgo] = []
    for f in filas:
        if not isinstance(f, dict) or "template-id" not in f:
            raise ReporteInvalido("Entrada de nuclei sin 'template-id'.")
        info = f.get("info") or {}
        clasif = info.get("classification") or {}
        cves = clasif.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        destino = f.get("matched-at") or f.get("host") or "?"
        hallazgos.append(Hallazgo(
            herramienta="nuclei",
            cve_o_regla=(cves[0].upper() if cves else f["template-id"]),
            severidad=severidad_desde_texto(info.get("severity")),
            evidencia_resumida=_recortar(f"{info.get('name') or f['template-id']} en {destino}"),
            remediacion=_recortar(info.get("remediation") or
                                  "Aplicar el parche o la configuración segura indicada por el fabricante.", 500),
            clave_dedupe=f"{f['template-id']}|{destino}|{f.get('matcher-name', '')}",
        ))
    return hallazgos


# ---------------------------------------------------------------- Trivy
def parsear_trivy(data: dict) -> list[Hallazgo]:
    if not isinstance(data, dict) or "Results" not in data:
        raise ReporteInvalido("No parece un reporte JSON de Trivy (falta 'Results').")
    hallazgos: list[Hallazgo] = []
    for res in data.get("Results") or []:
        target = res.get("Target") or "?"
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID") or "?"
            pkg = v.get("PkgName") or "?"
            inst = v.get("InstalledVersion") or "?"
            fixed = v.get("FixedVersion") or ""
            hallazgos.append(Hallazgo(
                herramienta="trivy",
                cve_o_regla=vid,
                severidad=severidad_desde_texto(v.get("Severity")),
                evidencia_resumida=_recortar(f"{pkg}@{inst} en {target}: {v.get('Title') or vid}"),
                remediacion=(f"Actualizar {pkg} a {fixed}." if fixed
                             else "Revisar el aviso del fabricante o aplicar mitigación en contenedor/dependencia."),
                clave_dedupe=f"vuln|{target}|{pkg}|{inst}|{vid}",
            ))
        for s in res.get("Secrets") or []:
            rule = s.get("RuleID") or "secret"
            linea = s.get("StartLine") or "?"
            # Nunca guardar Match ni el secreto real
            hallazgos.append(Hallazgo(
                herramienta="trivy",
                cve_o_regla=rule,
                severidad=severidad_desde_texto(s.get("Severity") or "high"),
                evidencia_resumida=_recortar(
                    f"Posible secreto ({s.get('Title') or rule}) en {target}:{linea}. Valor omitido por seguridad."),
                remediacion="Revocar y rotar la credencial expuesta y removerla del código/imagen.",
                clave_dedupe=f"secret|{target}|{linea}|{rule}",
            ))
    return hallazgos


# ---------------------------------------------------------------- TruffleHog
def parsear_trufflehog(contenido: str | list) -> list[Hallazgo]:
    if isinstance(contenido, list):
        filas = contenido
    else:
        filas = []
        for n, linea in enumerate(contenido.splitlines(), 1):
            if linea.strip():
                try:
                    filas.append(json.loads(linea))
                except json.JSONDecodeError as exc:
                    raise ReporteInvalido(f"Línea {n} de TruffleHog no es JSON válido.") from exc
    hallazgos: list[Hallazgo] = []
    for f in filas:
        if not isinstance(f, dict) or "DetectorName" not in f:
            raise ReporteInvalido("Entrada de TruffleHog sin 'DetectorName'.")
        det = f["DetectorName"]
        verificado = bool(f.get("Verified"))
        meta = (f.get("SourceMetadata") or {}).get("Data") or {}
        git = meta.get("Git") or meta.get("Filesystem") or {}
        archivo = git.get("file") or "?"
        linea = git.get("line") or "?"
        # Nunca guardar Raw / RawV2
        hallazgos.append(Hallazgo(
            herramienta="trufflehog",
            cve_o_regla=det,
            severidad="CRÍTICA" if verificado else "ALTA",
            evidencia_resumida=_recortar(
                f"Credencial {'ACTIVA (verificada)' if verificado else 'detectada'} ({det}) en {archivo}:{linea}. "
                "Valor omitido por seguridad."),
            remediacion="Revocar inmediatamente la credencial en el proveedor y purgarla del historial Git.",
            clave_dedupe=f"{det}|{archivo}|{linea}|{verificado}",
        ))
    return hallazgos


# ---------------------------------------------------------------- Semgrep
def parsear_semgrep(data: dict) -> list[Hallazgo]:
    if not isinstance(data, dict) or "results" not in data:
        raise ReporteInvalido("No parece un reporte JSON de Semgrep (falta 'results').")
    hallazgos: list[Hallazgo] = []
    for r in data.get("results") or []:
        check = r.get("check_id") or "semgrep-rule"
        path = r.get("path") or "?"
        linea = (r.get("start") or {}).get("line") or "?"
        extra = r.get("extra") or {}
        hallazgos.append(Hallazgo(
            herramienta="semgrep",
            cve_o_regla=check,
            severidad=severidad_desde_texto(extra.get("severity")),
            evidencia_resumida=_recortar(f"{path}:{linea} — {extra.get('message') or check}"),
            remediacion=_recortar(extra.get("fix") or "Revisar el patrón señalado y aplicar la corrección segura.", 400),
            clave_dedupe=f"{check}|{path}|{linea}",
        ))
    return hallazgos


# ---------------------------------------------------------------- SARIF 2.1.0 universal
def parsear_sarif(data: dict) -> list[Hallazgo]:
    if not isinstance(data, dict) or "runs" not in data:
        raise ReporteInvalido("No parece un archivo SARIF 2.1.0 válido (falta 'runs').")
    hallazgos: list[Hallazgo] = []
    for run in data.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = driver.get("name") or "sarif"
        reglas = {r.get("id"): r for r in (driver.get("rules") or []) if isinstance(r, dict)}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or "sarif-rule"
            regla = reglas.get(rid) or {}
            nivel = res.get("level") or ((regla.get("defaultConfiguration") or {}).get("level")) or "warning"
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri") or "?"
            linea = (loc.get("region") or {}).get("startLine") or "?"
            msg = (res.get("message") or {}).get("text") or rid
            hallazgos.append(Hallazgo(
                herramienta="sarif",
                cve_o_regla=rid,
                severidad=severidad_desde_texto(nivel),
                evidencia_resumida=_recortar(f"[{tool_name}] {uri}:{linea} — {msg}"),
                remediacion=_recortar(
                    ((regla.get("help") or {}).get("text") or "Revisar la regla SARIF y aplicar la corrección recomendada."),
                    400,
                ),
                clave_dedupe=f"{tool_name}|{rid}|{uri}|{linea}",
            ))
    return hallazgos


# ---------------------------------------------------------------- ARTEX (BaaRai/ARTEX)
def _redactar_evidencia(texto: str) -> str:
    import re
    texto = re.sub(
        r"(?i)\b(Authorization|Cookie|Set-Cookie|X-Api-Key)\s*[:=]\s*(?:Bearer\s+|Basic\s+)?[^\s;,\n]+",
        r"\1: [OMITIDO]",
        texto,
    )
    return re.sub(r"(?i)\bBearer\s+[^\s;,\n]+", "Bearer [OMITIDO]", texto)


def parsear_artex(data: dict | list) -> list[Hallazgo]:
    filas = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(filas, list):
        raise ReporteInvalido("No parece un reporte JSON de ARTEX (se esperaba lista o clave 'findings').")
    hallazgos: list[Hallazgo] = []
    for f in filas:
        if not isinstance(f, dict) or not (f.get("title") or f.get("name") or f.get("id")):
            raise ReporteInvalido("Entrada de ARTEX sin 'title', 'name' o 'id'.")
        titulo = str(f.get("title") or f.get("name") or f.get("id")).strip()
        regla = str(f.get("cve") or f.get("cwe") or f.get("rule_id") or f.get("id") or titulo[:40]).strip()
        destino = str(f.get("asset") or f.get("target") or f.get("url") or f.get("endpoint") or "sandbox").strip()
        resumen_raw = str(f.get("summary") or f.get("description") or f.get("evidence") or titulo)
        evidencia = _recortar(f"{titulo} en {destino} — {_redactar_evidencia(resumen_raw)}")
        remediacion = _recortar(
            str(f.get("remediation") or f.get("recommendation") or "Aplicar la mitigación recomendada y re-ejecutar el retest en ARTEX."),
            500,
        )
        hallazgos.append(Hallazgo(
            herramienta="artex",
            cve_o_regla=regla,
            severidad=severidad_desde_texto(f.get("severity")),
            evidencia_resumida=evidencia,
            remediacion=remediacion,
            clave_dedupe=f"{f.get('id') or regla}|{destino}|{titulo}",
        ))
    return hallazgos


def parsear(herramienta: str, crudo: bytes) -> list[Hallazgo]:
    if herramienta not in HERRAMIENTAS:
        raise ReporteInvalido(f"Herramienta no soportada: {herramienta}")
    try:
        texto = crudo.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ReporteInvalido("El archivo no está en UTF-8.") from exc
    if herramienta in ("nuclei", "trufflehog"):
        stripped = texto.lstrip()
        payload = json.loads(stripped) if stripped.startswith("[") else texto
        return parsear_nuclei(payload) if herramienta == "nuclei" else parsear_trufflehog(payload)
    try:
        data = json.loads(texto)
    except json.JSONDecodeError as exc:
        raise ReporteInvalido("El archivo no es JSON válido.") from exc
    if herramienta == "osv-scanner":
        return parsear_osv(data)
    if herramienta == "gitleaks":
        return parsear_gitleaks(data)
    if herramienta == "trivy":
        return parsear_trivy(data)
    if herramienta == "sarif":
        return parsear_sarif(data)
    if herramienta == "artex":
        return parsear_artex(data)
    return parsear_semgrep(data)


def huella(activo_id: int, h: Hallazgo) -> str:
    return hashlib.sha256(f"{activo_id}|{h.herramienta}|{h.clave_dedupe}".encode()).hexdigest()


def guardar_hallazgos(conn: sqlite3.Connection, activo_id: int, hallazgos: list[Hallazgo]) -> dict:
    """Inserta con deduplicación por huella. Un hallazgo 'parcheado' que reaparece vuelve a 'nuevo'."""
    ts = _ahora()
    nuevos = repetidos = 0
    for h in hallazgos:
        hu = huella(activo_id, h)
        fila = conn.execute("SELECT id, estado FROM hallazgos WHERE huella=?", (hu,)).fetchone()
        if fila:
            repetidos += 1
            estado = "nuevo" if fila["estado"] == "parcheado" else fila["estado"]
            conn.execute(
                "UPDATE hallazgos SET ultima_vez=?, veces_visto=veces_visto+1, severidad=?, "
                "evidencia_resumida=?, remediacion=?, estado=? WHERE id=?",
                (ts, h.severidad, h.evidencia_resumida, h.remediacion, estado, fila["id"]),
            )
        else:
            nuevos += 1
            conn.execute(
                "INSERT INTO hallazgos (huella, activo_id, herramienta, cve_o_regla, severidad, "
                "evidencia_resumida, remediacion, estado, primera_vez, ultima_vez) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'nuevo', ?, ?)",
                (hu, activo_id, h.herramienta, h.cve_o_regla, h.severidad, h.evidencia_resumida,
                 h.remediacion, ts, ts),
            )
    return {"nuevos": nuevos, "repetidos": repetidos, "total": len(hallazgos)}


_SEV_DEFECTDOJO = {
    "CRÍTICA": "Critical", "ALTA": "High", "MEDIA": "Medium", "BAJA": "Low", "DESCONOCIDA": "Info",
}


def exportar_defectdojo(filas: list[dict]) -> dict:
    """Exporta hallazgos al formato JSON 'Generic Findings Import' de DefectDojo."""
    findings = []
    for f in filas:
        cve = f["cve_o_regla"] if str(f["cve_o_regla"]).startswith("CVE-") else None
        findings.append({
            "title": f"[{f['herramienta']}] {f['cve_o_regla']} en {f['activo']}",
            "date": (f.get("primera_vez") or "")[:10],
            "severity": _SEV_DEFECTDOJO.get(f["severidad"], "Info"),
            "description": f["evidencia_resumida"],
            "mitigation": f["remediacion"],
            "active": f["estado"] in ("nuevo", "en_revisión"),
            "verified": f["estado"] == "en_revisión",
            "false_p": f["estado"] == "falso_positivo",
            "is_mitigated": f["estado"] == "parcheado",
            "unique_id_from_tool": f["huella"],
            "component_name": f["activo"],
            "tags": [f["herramienta"], "portal-seguridad-abierto"],
            **({"cve": cve} if cve else {}),
        })
    return {"findings": findings}
