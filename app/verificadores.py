"""Motor de herramientas de verificación defensiva (estáticas y de configuración):
1. Auditor estático de código, secretos y configuración (inspirado en security-audit-skill / Semgrep / Gitleaks).
2. Verificador Blue Team de endurecimiento anti-ingeniería inversa IA (inspirado en qybaihe/bla).
3. Generador de pipeline CI/CD seguro (GitHub Actions) orquestando OSV-Scanner, Gitleaks, Trivy, SARIF y DefectDojo.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

# Reglas estáticas defensivas (sin ejecución de código ni almacenamiento de secretos)
@dataclass(frozen=True)
class ReglaEstatica:
    id: str
    severidad: str  # CRÍTICA | ALTA | MEDIA | BAJA
    categoria: str
    patron: re.Pattern[str]
    mensaje: str
    remediacion: str
    ocultar_valor: bool = False


REGLAS_CODIGO: tuple[ReglaEstatica, ...] = (
    ReglaEstatica(
        "SEC-001", "CRÍTICA", "Secreto expuesto",
        re.compile(r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
        "Posible credencial o clave privada hardcodeada en el código.",
        "Revocá la credencial inmediatamente, movela a variables de entorno o Secret Manager y purgala del historial Git.",
        ocultar_valor=True,
    ),
    ReglaEstatica(
        "SEC-002", "ALTA", "Secreto expuesto",
        re.compile(r"""(?i)\b(?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*["'][^"'\s]{8,}["']"""),
        "Posible contraseña o token literal en el código fuente.",
        "Reemplazá el literal por os.environ / process.env y usá Gitleaks o TruffleHog en pre-commit.",
        ocultar_valor=True,
    ),
    ReglaEstatica(
        "CODE-001", "CRÍTICA", "Ejecución arbitraria",
        re.compile(r"\b(?:eval|exec)\s*\("),
        "Uso de eval()/exec(), propenso a ejecución remota de código si recibe entrada externa.",  # nosec
        "Reemplazá por parsers seguros (json.loads, ast.literal_eval) o lógica explícita.",
    ),
    ReglaEstatica(
        "CODE-002", "ALTA", "Inyección de comandos",
        re.compile(r"\bsubprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True|\bos\.system\s*\("),
        "Invocación de shell con posible inyección de comandos.",
        "Pasá argumentos como lista con shell=False y validá estrictamente las entradas.",
    ),
    ReglaEstatica(
        "CODE-003", "ALTA", "Inyección SQL",
        re.compile(r"""(?i)\b(?:execute|query)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|%|\.format))"""),
        "Posible consulta SQL construida por concatenación o f-string.",
        "Usá siempre consultas parametrizadas (? o %s) para separar SQL y datos.",
    ),
    ReglaEstatica(
        "CODE-004", "ALTA", "XSS / DOM inseguro",
        re.compile(r"\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)\b"),
        "Inserción directa de HTML en el DOM, riesgosa para Cross-Site Scripting (XSS).",
        "Usá textContent, escape estricto o un sanitizador verificado (DOMPurify) junto con CSP.",
    ),
    ReglaEstatica(
        "CODE-005", "ALTA", "Deserialización insegura",
        re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "Deserialización insegura (pickle o yaml.load sin SafeLoader).",
        "Usá json o yaml.safe_load() para datos no confiables.",
    ),
    ReglaEstatica(
        "CFG-001", "ALTA", "TLS deshabilitado",
        re.compile(r"\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        "Verificación de certificados TLS deshabilitada (vulnerable a ataques MitM).",
        "Mantené siempre la validación TLS activa en producción.",
    ),
    ReglaEstatica(
        "CFG-002", "MEDIA", "Modo debug activo",
        re.compile(r"(?i)\bDEBUG\s*=\s*True\b"),
        "Modo DEBUG activo; puede exponer trazas, variables internas o consolas interactivas.",
        "Controlá DEBUG mediante variable de entorno con valor por defecto False.",
    ),
    ReglaEstatica(
        "DOCKER-001", "MEDIA", "Contenedor como root",
        re.compile(r"(?i)^\s*USER\s+root\b"),
        "El contenedor se ejecuta explícitamente como usuario root.",
        "Creá y usá un usuario sin privilegios (USER appuser) en el Dockerfile.",
    ),
    ReglaEstatica(
        "CI-001", "MEDIA", "Cadena de suministro CI",
        re.compile(r"uses:\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|v\d+)\s*$"),
        "GitHub Action referenciada por rama o tag mutable en lugar de commit SHA completo.",
        "Fijá la Action a su SHA de 40 caracteres (ej. actions/checkout@<sha>) para prevenir ataques de cadena de suministro.",
    ),
)


def auditar_codigo_estatico(codigo: str, nombre_archivo: str = "snippet.txt") -> dict:
    """Ejecuta verificación estática defensiva sobre un fragmento de código o configuración."""
    hallazgos: list[dict] = []
    for num, linea in enumerate(codigo.splitlines(), 1):
        if "# nosec" in linea or "// nosec" in linea:
            continue
        for regla in REGLAS_CODIGO:
            if regla.patron.search(linea):
                fragmento = "[valor omitido por seguridad]" if regla.ocultar_valor else linea.strip()[:140]
                hallazgos.append({
                    "regla": regla.id,
                    "severidad": regla.severidad,
                    "categoria": regla.categoria,
                    "archivo": nombre_archivo,
                    "linea": num,
                    "fragmento": fragmento,
                    "mensaje": regla.mensaje,
                    "remediacion": regla.remediacion,
                })

    peso = {"CRÍTICA": 30, "ALTA": 20, "MEDIA": 10, "BAJA": 5}
    descuento = sum(peso.get(h["severidad"], 5) for h in hallazgos)
    puntaje = max(0, 100 - descuento)
    return {
        "archivo": nombre_archivo,
        "lineas_analizadas": len(codigo.splitlines()),
        "total_hallazgos": len(hallazgos),
        "puntaje": puntaje,
        "hallazgos": hallazgos,
        "sarif": hallazgos_a_sarif(hallazgos),
        "fuente": "Reglas estáticas defensivas inspiradas en OWASP, Gitleaks, Semgrep y cloudflare/security-audit-skill.",
    }


def hallazgos_a_sarif(hallazgos: list[dict]) -> dict:
    """Convierte hallazgos estáticos al formato estándar SARIF 2.1.0 (compatible con GitHub Code Scanning y /analisis)."""
    niveles = {"CRÍTICA": "error", "ALTA": "error", "MEDIA": "warning", "BAJA": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SeguridadAbierta-Verificador",
                    "version": "0.4.0",
                    "informationUri": "https://seguridad-abierta.cloud.run/verificacion",
                }
            },
            "results": [
                {
                    "ruleId": h["regla"],
                    "level": niveles.get(h["severidad"], "warning"),
                    "message": {"text": f"{h['mensaje']} Remediación: {h['remediacion']}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": h["archivo"]},
                            "region": {"startLine": h["linea"]},
                        }
                    }],
                }
                for h in hallazgos
            ],
        }],
    }


# ------------------------------------------------------------------ Verificador Blue Team (qybaihe/bla)
def verificar_hardening_blueteam(contenido: str, tipo: str = "package_json") -> dict:
    """Evalúa endurecimiento frente a inspección y agentes de ingeniería inversa IA (inspirado en qybaihe/bla)."""
    checks: list[dict] = []
    texto = contenido or ""
    bajo = texto.lower()

    def agregar(nombre: str, ok: bool, riesgo: str, tip: str) -> None:
        checks.append({"control": nombre, "ok": ok, "riesgo": riesgo, "recomendacion": "" if ok else tip})

    if tipo == "package_json":
        try:
            data = json.loads(texto)
        except json.JSONDecodeError as exc:
            raise ValueError("El contenido no es un package.json válido.") from exc
        scripts = json.dumps(data.get("scripts") or {}).lower()
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        agregar(
            "Sin source maps públicos en build de producción",
            "sourcemap" not in scripts or "sourcemap=false" in scripts or "sourcemap false" in scripts,
            "ALTO",
            "Desactivá los source maps en producción (ej. build.sourcemap: false) para no entregar el código fuente original.",
        )
        agregar(
            "Sin flags de depuración (--inspect) en scripts de inicio",
            "--inspect" not in scripts,
            "ALTO",
            "Eliminá --inspect / --inspect-brk de los scripts de arranque en producción.",
        )
        agregar(
            "Dependencias de seguridad / auditoría en scripts",
            any(k in scripts for k in ("audit", "osv", "lint", "sec")),
            "MEDIO",
            "Sumá un script de verificación (ej. npm audit --omit=dev o osv-scanner) antes del despliegue.",
        )
        usa_electron = "electron" in deps
        if usa_electron:
            agregar(
                "Protección de empaquetado Electron (ASAR / hardening)",
                any(k in deps or k in scripts for k in ("bla", "bytenode", "obfuscator", "asarmor")),
                "ALTO",
                "Los archivos Electron ASAR se extraen trivialmente: aplicá endurecimiento (ej. qybaihe/bla) y mové secretos/lógica sensible al backend.",
            )
    elif tipo == "dockerfile":
        agregar(
            "Usuario sin privilegios (non-root)",
            bool(re.search(r"(?im)^\s*USER\s+(?!root\b)\S+", texto)),
            "ALTO",
            "Agregá un usuario dedicado sin privilegios (USER appuser) antes del CMD/ENTRYPOINT.",
        )
        agregar(
            "Imagen base con versión fija (sin :latest)",
            not bool(re.search(r"(?im)^\s*FROM\s+\S+:latest\b", texto)),
            "MEDIO",
            "Fijá versión exacta o digest SHA256 en FROM para evitar cambios inesperados de cadena de suministro.",
        )
        agregar(
            "Sin secretos embebidos en ENV/ARG",
            not bool(re.search(r"(?i)(?:ENV|ARG)\s+\S*(?:SECRET|PASSWORD|TOKEN|API_KEY)\s*=", texto)),
            "CRÍTICO",
            "Nunca inyectes secretos en ENV/ARG del Dockerfile (quedan en las capas de la imagen); usá Secret Manager en runtime.",
        )
        agregar(
            "Construcción multi-etapa o limpieza de cachés",
            len(re.findall(r"(?im)^\s*FROM\s+", texto)) >= 2 or "--no-cache" in bajo,
            "BAJO",
            "Usá multi-stage builds o --no-cache para reducir superficie de ataque y evitar herramientas de compilación en producción.",
        )
    else:  # config_web / vite / next / general
        agregar(
            "Source maps de producción deshabilitados",
            "sourcemap: false" in bajo or "productionbrowsersourcemaps: false" in bajo or "sourcemap" not in bajo,
            "ALTO",
            "Configurá sourcemap: false (Vite) o productionBrowserSourceMaps: false (Next.js).",
        )
        agregar(
            "Sin claves privadas ni prompts internos expuestos al cliente",
            not bool(re.search(r"(?i)(?:NEXT_PUBLIC_|VITE_)\S*(?:SECRET|PRIVATE|TOKEN|KEY)", texto)),
            "CRÍTICO",
            "Ninguna variable NEXT_PUBLIC_* o VITE_* debe contener secretos: todo el frontend es visible al usuario y agentes IA.",
        )
        agregar(
            "Sin modo debug / trazas verbosas habilitadas",
            "debug: true" not in bajo and "debug=true" not in bajo,
            "MEDIO",
            "Desactivá debug en producción para evitar fuga de rutas y lógica interna.",
        )

    ok_count = sum(1 for c in checks if c["ok"])
    puntaje = int(round((ok_count / max(1, len(checks))) * 100))
    return {
        "tipo": tipo,
        "puntaje": puntaje,
        "aprobados": ok_count,
        "total_controles": len(checks),
        "controles": checks,
        "referencia": "Inspirado en qybaihe/bla (https://github.com/qybaihe/bla) y OWASP Application Hardening.",
    }


# ------------------------------------------------------------------ Generador de pipeline CI/CD
def generar_pipeline_ci(stack: str, herramientas: list[str]) -> str:
    """Genera un workflow YAML de GitHub Actions listo para usar en repositorios propios."""
    stack = stack if stack in ("python", "node", "go", "docker") else "python"
    herrs = set(herramientas)
    pasos = [
        "      - name: Descargar repositorio\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
    ]
    if "osv" in herrs:
        pasos.append(
            "      - name: Auditar dependencias con google/osv-scanner\n"
            "        run: |\n"
            "          go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.0.0\n"
            "          osv-scanner scan source -r --format sarif --output osv.sarif.json ."
        )
    if "gitleaks" in herrs:
        pasos.append(
            "      - name: Buscar secretos con gitleaks\n"
            "        run: gitleaks detect --source . --report-format sarif --report-path gitleaks.sarif.json --redact"
        )
    if "trivy" in herrs or stack == "docker":
        pasos.append(
            "      - name: Escanear filesystem y Dockerfile con aquasecurity/trivy\n"
            "        run: trivy fs --format sarif --output trivy.sarif.json --severity HIGH,CRITICAL ."
        )
    if "semgrep" in herrs:
        pasos.append(
            "      - name: Análisis estático SAST con semgrep\n"
            "        run: semgrep scan --config auto --sarif --output semgrep.sarif.json ."
        )
    if "bla" in herrs:
        pasos.append(
            "      - name: Verificar endurecimiento anti-ingeniería inversa (qybaihe/bla)\n"
            "        run: echo 'Ejecutar perfil Blue Team de qybaihe/bla sobre artefactos de build antes de publicar'"
        )
    if "staging" in herrs:
        pasos.append(
            "      - name: Gate controlado en staging (solo entorno propio autorizado)\n"
            "        if: github.ref == 'refs/heads/staging'\n"
            "        run: echo 'Ejecutar nuclei-templates / strix / shannon únicamente contra $STAGING_URL autorizado y exportar SARIF'"
        )

    return (
        f"name: Verificacion de Seguridad ({stack})\n\n"
        "on:\n  push:\n    branches: [main]\n  pull_request:\n\n"
        "permissions:\n  contents: read\n  security-events: write\n\n"
        "jobs:\n  verificacion-defensiva:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "\n\n".join(pasos)
        + "\n"
    )


# ------------------------------------------------------------------ Laboratorio Sandbox ARTEX (BaaRai/ARTEX)
def generar_lab_artex(entorno: str = "juice_shop", objetivo_staging: str = "", aprobacion_humana: bool = True) -> dict:
    """Genera comandos oficiales y reglas de alcance seguro para probar ARTEX solo en sandbox local/staging."""
    if entorno == "staging":
        obj = (objetivo_staging or "").strip()
        if not obj or not obj.startswith(("http://", "https://")):
            raise ValueError("Para staging propio, indicá una URL válida (ej. https://staging.mi-empresa.local).")
        allowlist = [obj]
        comando_objetivo = f"# Usá tu entorno de staging autorizado ya desplegado en: {obj}"
    else:
        obj = "http://127.0.0.1:3000"
        allowlist = ["127.0.0.1:3000", "host.docker.internal:3000"]
        comando_objetivo = (
            "# 1. Levantar objetivo local de práctica (OWASP Juice Shop atado SOLO a 127.0.0.1)\n"
            "docker run -d --name juice-shop-sandbox -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest"
        )

    scope = {
        "entorno": entorno,
        "uso_responsable": "Exclusivamente laboratorio local o entorno staging propio con autorización escrita.",
        "allowlist": allowlist,
        "denylist": ["*.prod.*", "169.254.169.254", "metadata.google.internal"],
        "frenos": {
            "human_in_the_loop_approval": bool(aprobacion_humana),
            "max_turns": 25,
            "rate_limit_rps": 5,
            "egress_proxy_enforced": True,
        },
    }
    comandos = (
        f"{comando_objetivo}\n\n"
        "# 2. Clonar y compilar ARTEX oficial (BaaRai/ARTEX)\n"
        "git clone https://github.com/BaaRai/ARTEX.git && cd ARTEX\n"
        "cp .env.example .env   # configurar POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN y clave LLM o Ollama local\n"
        "docker compose build artex artex-runner\n"
        "docker compose --profile build-only build artex-worker artex-egress-proxy\n"
        "docker compose up -d\n\n"
        "# 3. Obtener el token inicial y abrir el panel local\n"
        "docker compose logs artex | grep 'Setup token'\n"
        "# Panel: http://localhost:8787  (aplicar las reglas de allowlist/frenos antes de crear la tarea)"
    )
    return {
        "objetivo": obj,
        "scope_json": scope,
        "comandos": comandos,
        "referencia": "BaaRai/ARTEX (https://github.com/BaaRai/ARTEX) · OWASP Juice Shop (https://owasp.org/www-project-juice-shop/)",
    }

