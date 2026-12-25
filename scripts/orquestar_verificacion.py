"""Orquestador defensivo multi-herramienta para repositorios propios o autorizados.

Uso:
    .venv/bin/python -m scripts.orquestar_verificacion --objetivo . --salida ./reportes_verificacion

Ejecuta el auditor estático integrado (siempre disponible) y, si están instalados en el entorno,
orquesta osv-scanner, gitleaks, trivy y semgrep en modo pasivo/local, normalizando todos los
hallazgos en:
  - informe_verificacion.md   (resumen legible en español)
  - resultados.sarif.json     (SARIF 2.1.0 para GitHub Code Scanning / /analisis)
  - defectdojo_findings.json  (Generic Findings Import para DefectDojo)
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import analisis, verificadores

EXTENSIONES_TEXTO = {".py", ".js", ".ts", ".jsx", ".tsx", ".yml", ".yaml", ".json", ".env", ".conf", ".sh"}
IGNORAR_DIRS = {".git", ".venv", "venv", "vendor", "node_modules", "__pycache__", ".pytest_cache", "data", "reportes_verificacion"}


def _escanear_estatico_local(raiz: Path) -> list[dict]:
    hallazgos: list[dict] = []
    for ruta in sorted(raiz.rglob("*")):
        if any(p in IGNORAR_DIRS for p in ruta.parts) or not ruta.is_file():
            continue
        if ruta.suffix.lower() not in EXTENSIONES_TEXTO and ruta.name.lower() != "dockerfile":
            continue
        if ruta.stat().st_size > 256 * 1024:
            continue
        try:
            texto = ruta.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(ruta.relative_to(raiz))
        res = verificadores.auditar_codigo_estatico(texto, nombre_archivo=rel)
        hallazgos.extend(res["hallazgos"])
    return hallazgos


def _ejecutar_herramienta_externa(nombre: str, cmd: list[str], salida: Path, herramienta_parser: str) -> list[analisis.Hallazgo]:
    if not shutil.which(cmd[0]):
        return []
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not salida.exists() or salida.stat().st_size == 0:
        return []
    try:
        return analisis.parsear(herramienta_parser, salida.read_bytes())
    except analisis.ReporteInvalido:
        return []


def orquestar(objetivo: Path, dir_salida: Path) -> dict:
    dir_salida.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    estaticos = _escanear_estatico_local(objetivo)
    herramientas_usadas = ["verificador-estatico-integrado"]

    externos: list[analisis.Hallazgo] = []
    planes = [
        ("osv-scanner", ["osv-scanner", "scan", "source", "-r", "--format", "json", "--output", str(dir_salida / "osv.json"), str(objetivo)], dir_salida / "osv.json", "osv-scanner"),
        ("gitleaks", ["gitleaks", "detect", "--source", str(objetivo), "--no-git", "--report-format", "json", "--report-path", str(dir_salida / "gitleaks.json")], dir_salida / "gitleaks.json", "gitleaks"),
        ("trivy", ["trivy", "fs", "--format", "json", "-o", str(dir_salida / "trivy.json"), str(objetivo)], dir_salida / "trivy.json", "trivy"),
        ("semgrep", ["semgrep", "scan", "--config", "auto", "--json", "-o", str(dir_salida / "semgrep.json"), str(objetivo)], dir_salida / "semgrep.json", "semgrep"),
    ]
    for nombre, cmd, archivo, parser in planes:
        if shutil.which(cmd[0]):
            herramientas_usadas.append(nombre)
            externos.extend(_ejecutar_herramienta_externa(nombre, cmd, archivo, parser))

    # Convertir hallazgos estáticos al formato común para DefectDojo
    filas_dd = [
        {
            "activo": objetivo.name,
            "herramienta": "verificador-estatico",
            "cve_o_regla": h["regla"],
            "severidad": h["severidad"],
            "evidencia_resumida": f"{h['archivo']}:{h['linea']} — {h['mensaje']}",
            "remediacion": h["remediacion"],
            "estado": "nuevo",
            "primera_vez": ts[:10],
            "huella": f"est-{h['regla']}-{h['archivo']}-{h['linea']}",
        }
        for h in estaticos
    ] + [
        {
            "activo": objetivo.name,
            "herramienta": h.herramienta,
            "cve_o_regla": h.cve_o_regla,
            "severidad": h.severidad,
            "evidencia_resumida": h.evidencia_resumida,
            "remediacion": h.remediacion,
            "estado": "nuevo",
            "primera_vez": ts[:10],
            "huella": h.clave_dedupe,
        }
        for h in externos
    ]

    (dir_salida / "resultados.sarif.json").write_text(
        json.dumps(verificadores.hallazgos_a_sarif(estaticos), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (dir_salida / "defectdojo_findings.json").write_text(
        json.dumps(analisis.exportar_defectdojo(filas_dd), indent=2, ensure_ascii=False), encoding="utf-8"
    )

    conteo = {s: sum(1 for f in filas_dd if f["severidad"] == s) for s in analisis.SEVERIDADES}
    lineas_md = [
        f"# Informe de Verificación Defensiva — `{objetivo.name}`",
        f"- **Fecha:** {ts}",
        f"- **Herramientas ejecutadas:** {', '.join(herramientas_usadas)}",
        f"- **Total hallazgos:** {len(filas_dd)} (CRÍTICA: {conteo['CRÍTICA']}, ALTA: {conteo['ALTA']}, MEDIA: {conteo['MEDIA']}, BAJA: {conteo['BAJA']})",
        "",
    ]
    if filas_dd:
        lineas_md.append("| Severidad | Herramienta | Regla / CVE | Evidencia | Remediación |")
        lineas_md.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in filas_dd[:100]:
            lineas_md.append(f"| {f['severidad']} | {f['herramienta']} | `{f['cve_o_regla']}` | {f['evidencia_resumida']} | {f['remediacion']} |")
    else:
        lineas_md.append("Sin hallazgos detectados.")
    (dir_salida / "informe_verificacion.md").write_text("\n".join(lineas_md) + "\n", encoding="utf-8")

    return {"herramientas": herramientas_usadas, "total": len(filas_dd), "conteo": conteo}


def main() -> int:
    ap = argparse.ArgumentParser(description="Orquestador defensivo de verificación para repositorios propios.")
    ap.add_argument("--objetivo", default=".", help="Ruta local del repositorio propio a verificar.")
    ap.add_argument("--salida", default="./reportes_verificacion", help="Carpeta donde guardar Markdown, SARIF y DefectDojo JSON.")
    ap.add_argument("--fail-on", choices=("NONE", "CRÍTICA", "ALTA"), default="NONE", help="Falla el exit code si hay hallazgos de esa severidad.")
    args = ap.parse_args()

    res = orquestar(Path(args.objetivo).resolve(), Path(args.salida).resolve())
    print(json.dumps(res, ensure_ascii=False))
    if args.fail_on == "CRÍTICA" and res["conteo"]["CRÍTICA"] > 0:
        return 1
    if args.fail_on == "ALTA" and (res["conteo"]["CRÍTICA"] + res["conteo"]["ALTA"]) > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
