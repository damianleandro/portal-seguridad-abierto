# Portal Abierto de Ciberseguridad y Brechas — Proyecto Antigravity

> Archivo maestro de instrucciones para Google Antigravity (`AGENTS.md`).
> Se carga automáticamente en cada sesión dentro de este workspace.

## 1. Objetivo del proyecto
Articular un **portal abierto de referencia** sobre ciberseguridad en español que combine:
1. **Estado actual de brechas y alertas cotidianas:** monitoreo continuo de noticias, CVEs, catálogos de explotación activa (KEV) y filtraciones que afecten herramientas de uso diario (navegadores, celulares, mensajería, correo, routers, bancos, paquetes de software y pymes).
2. **Análisis de seguridad en capas:** integración de escáneres abiertos para dependencias, contenedores, credenciales filtradas y verificaciones web **exclusivamente sobre activos propios o expresamente autorizados**.
3. **Comunicación clara y accionable:** traducir cada hallazgo técnico a tres preguntas simples: **¿Qué pasó?**, **¿Me afecta?** y **¿Qué hago hoy?**

## 2. Repositorios base recomendados
1. **Brechas actuales e inteligencia de amenazas:**
   - [vulnerability-lookup/vulnerability-lookup](https://github.com/vulnerability-lookup/vulnerability-lookup) — Correlación de CVEs, catálogos KEV (CISA/ENISA), puntajes EPSS, *watchlists*, feeds RSS/Atom, API REST y dumps NDJSON.
   - [OpenCTI-Platform/opencti](https://github.com/opencti-platform/opencti) (Apache-2.0, GraphQL + cliente Python) — Grafo STIX 2.1 para relacionar brechas con campañas y actores reales.
2. **Análisis de código, dependencias, contenedores y secretos:**
   - [google/osv-scanner](https://github.com/google/osv-scanner) (Go, API `osv.dev` + modo offline) — Lockfiles, contenedores, licencias y remediación guiada.
   - **Gitleaks / TruffleHog** — Detección de credenciales filtradas (pre-commit/CI y verificación de vigencia de tokens).
3. **Verificación externa y auditoría con agentes:**
   - [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (YAML abierto) — Plantillas actualizadas para verificar exposiciones en activos autorizados.
   - [usestrix/strix](https://github.com/usestrix/strix) y [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) — Validación dinámica con PoC en entornos de prueba (*staging*).
   - [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) — Revisión de código en 6 fases con validación adversaria.
4. **Consolidación y portal central:**
   - [DefectDojo/django-defectdojo](https://github.com/defectdojo/django-defectdojo) (Python/Django, API REST, Docker Compose) — Ingesta multi-escáner, deduplicación, historial y reportes.
   - **beenuar/AiSOC** (opcional) — Triaje asistido con modelos locales/en la nube y servidor MCP.

## 3. Skills del proyecto (en `.agents/skills/`)
- `@.agents/skills/monitoreo-brechas-cotidianas/SKILL.md` — Criterios y condiciones para filtrar noticias/brechas con impacto cotidiano real.
- `@.agents/skills/orquestar-analisis-seguridad/SKILL.md` — Ejecución y normalización de escaneos autorizados (`osv-scanner`, `Gitleaks`, `nuclei-templates`).
- `@.agents/skills/publicar-portal-referencia/SKILL.md` — Formato editorial claro, verificado y citable para publicar en el portal abierto.

Reglas y matriz de monitoreo editables en `@docs/fuentes_y_condiciones_monitoreo.md`.

## 4. Reglas éticas, de seguridad y rigor (obligatorias)
1. **Solo activos propios o autorizados:** Prohibido ejecutar escaneos activos, plantillas de Nuclei o pruebas de PoC contra dominios o sistemas de terceros sin permiso documentado.
2. **Verificación de fuentes:** Todo aviso de brecha debe citar la fuente primaria (aviso oficial del fabricante, CVE/NVD, CISA/ENISA KEV, CERT nacional o `vulnerability-lookup`). No amplificar rumores ni filtraciones sin confirmar.
3. **Higiene de cadena de suministro:** Fijar versiones exactas (y hashes/SHAs en GitHub Actions) de toda herramienta, plugin MCP o escáner externo antes de integrarlo.
4. **Sin secretos en Git:** Usar variables de entorno o `~/.gemini/config/mcp_config.json`.
5. **Tono práctico sin alarmismo:** Diferenciar claramente entre *"existe una vulnerabilidad teórica"* y *"se está explotando activamente hoy"*.
