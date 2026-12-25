# Portal Abierto de Ciberseguridad (Blueprint Antigravity)

Proyecto listo para abrir en **Google Antigravity** (IDE o CLI `agy`) orientado a construir un **portal abierto de referencia** sobre brechas actuales, análisis de seguridad en capas y eventos de ciberseguridad con impacto cotidiano.

## Estructura incluida
```text
portal_seguridad_abierto_antigravity/
├── AGENTS.md                                          # Instrucciones maestras, repos base y límites éticos
├── README.md                                          # Esta guía con enlaces y pasos de inicio
├── docs/
│   └── fuentes_y_condiciones_monitoreo.md             # Fuentes, frecuencias y reglas de priorización
└── .agents/
    ├── mcp_config.json                                # Plantilla MCP (desactivados por defecto)
    └── skills/
        ├── monitoreo-brechas-cotidianas/SKILL.md      # Filtro de eventos cotidianos y severidad real
        ├── orquestar-analisis-seguridad/SKILL.md      # Integración de escáneres abiertos autorizados
        └── publicar-portal-referencia/SKILL.md        # Formato editorial claro sin alarmismo
```

## Repositorios base y enlaces oficiales
| Capa | Repositorio | Rol en el portal |
| :--- | :--- | :--- |
| Brechas y KEV/EPSS | [vulnerability-lookup/vulnerability-lookup](https://github.com/vulnerability-lookup/vulnerability-lookup) | Feed vivo y buscador de brechas actuales |
| Inteligencia de amenazas | [OpenCTI-Platform/opencti](https://github.com/opencti-platform/opencti) | Contexto de campañas y técnicas (STIX 2.1) |
| Dependencias y contenedores | [google/osv-scanner](https://github.com/google/osv-scanner) | Análisis SCA/contenedores/licencias (con modo offline) |
| Verificación web/API | [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | Plantillas actualizadas para activos autorizados |
| Validación con agentes | [usestrix/strix](https://github.com/usestrix/strix) · [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | Pruebas dinámicas en entornos *staging* |
| Auditoría de código | [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | Revisión en 6 fases con validación adversaria |
| Consola unificada | [DefectDojo/django-defectdojo](https://github.com/defectdojo/django-defectdojo) | Ingesta multi-escáner, deduplicación y reportes |

## Cómo abrirlo en Antigravity
1. Descomprimí la carpeta en tu equipo.
2. Abrila desde **Antigravity IDE** (`Open Folder`) o desde terminal con `agy`.
3. Pedile al agente: *"Revisá @AGENTS.md y @docs/fuentes_y_condiciones_monitoreo.md y generame el MVP del portal (FastAPI + SQLite + interfaz web clara) consumiendo el feed KEV/EPSS y preparando la sección de análisis propios"*.
4. Recordá fijar versiones exactas de dependencias, acciones y servidores MCP antes de desplegar en producción.

---

## Plataforma implementada (FastAPI + SQLite)

### Los 3 pilares del portal
1. **Autoauditoría (`/autoauditoria`)**:
   - Comprobador de contraseñas filtradas con *k-anonymity* (HIBP Pwned Passwords; la clave nunca sale del navegador).
   - Búsqueda de exposición de dominio/servicio en brechas confirmadas (HIBP) y sitios de extorsión (Ransomware.live).
   - Auditoría de dependencias en vivo (`requirements.txt`, `package.json`, `go.mod`) contra **OSV.dev**.
   - Autoevaluación interactiva de higiene digital (Personal / PyME) con plan de acción priorizado.
2. **Análisis e inteligencia de amenazas (`/alertas`, `/deepweb`, `/analisis`, `/resumen-semanal`)**:
   - Ingesta multi-fuente: **CISA KEV + FIRST EPSS + ENISA EUVD (CVSS) + HIBP Breaches + Ransomware.live (Deep Web CTI)**.
   - Importación de reportes sobre activos propios/autorizados: **osv-scanner**, **Gitleaks**, **nuclei**, **Trivy**, **TruffleHog** y **Semgrep** (sin almacenar nunca secretos).
   - Exportación compatible con **DefectDojo** (`/api/analisis/export-defectdojo`, formato *Generic Findings Import*).
3. **Concientización y ecosistema (`/concientizacion`, `/ecosistema`)**:
   - Guías prácticas sin jerga (primeras 24 h ante incidentes, phishing/smishing/QR) + mini-test interactivo.
   - Catálogo verificado de repositorios Open Source de GitHub integrados y compatibles.

### Arranque rápido
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp .env.example .env            # definí PORTAL_ADMIN_PASSWORD (no se versiona)
.venv/bin/python -m scripts.actualizar_feeds          # descarga KEV, EPSS, EUVD, HIBP y Ransomware.live
set -a && . ./.env && set +a && .venv/bin/uvicorn app.main:app --port 8000
.venv/bin/python -m pytest -q                         # pruebas
```
Cron sugerido (cada 6 h): `0 */6 * * * cd /ruta && .venv/bin/python -m scripts.actualizar_feeds`

### Área privada (`/admin`, `/analisis`)
- Protegida con HTTP Basic (`PORTAL_ADMIN_USER` / `PORTAL_ADMIN_PASSWORD`); sin contraseña el área queda deshabilitada.
- POST con verificación de origen (anti-CSRF) y cabeceras de seguridad (CSP estricta `script-src 'self'`, `nosniff`, `DENY`).
- Fichas manuales: fuente primaria `https` obligatoria; el nivel lo calcula la matriz.
- Análisis propios: un reporte solo se importa sobre un **activo registrado con referencia de autorización** y confirmación explícita. El portal no ejecuta escaneos contra terceros.

