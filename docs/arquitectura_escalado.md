# Arquitectura y hoja de ruta para escalar a aplicación completa

Este proyecto nació como portal web liviano (FastAPI + SQLite) y ya incorpora las bases para escalar a una **aplicación multiplataforma (PWA + móvil nativa + backend escalable)**.

## 1. Estado actual (v0.3 — App-ready)
- **PWA instalable:** `manifest.webmanifest` + Service Worker (`/sw.js`) + navegación inferior táctil optimizada para celulares (Android / iOS).
- **API REST versionada (`/api/v1/*` + `/api/docs`):**
  - `GET /api/v1/resumen` — métricas de portada y conteos por nivel.
  - `GET /api/alertas` y `GET /api/alertas/{id}` — feed paginado y filtrable.
  - `GET /api/v1/deepweb` — monitor CTI de extorsión ransomware (Ransomware.live).
  - `GET /api/v1/fuentes` — catálogo estructurado de fuentes primarias citadas.
  - `GET /api/autoauditoria/password-range/{prefix}` — proxy *k-anonymity* HIBP.
  - `GET /api/autoauditoria/exposicion` — búsqueda en brechas HIBP + Deep Web.
  - `POST /api/autoauditoria/dependencias` — auditoría en vivo contra OSV.dev.
  - `POST /api/autoauditoria/cabeceras` — inspector pasivo OWASP Secure Headers (anti-SSRF).
  - `GET /api/autoauditoria/correo-dominio` — auditoría pasiva SPF/DMARC vía DoH.
  - `GET /api/analisis/export-defectdojo` — exportación *Generic Findings* para DefectDojo.
- **CORS configurable:** variable `PORTAL_CORS_ORIGINS` lista para conectar un frontend React/Flutter/Capacitor desacoplado.

## 2. Ruta de escalado en Google Cloud (cuando crezca el tráfico)
| Necesidad | Estado actual (Starter Tier) | Paso siguiente (Producción escalable) |
| :--- | :--- | :--- |
| **Base de datos** | SQLite local empaquetada (`data/portal_seguridad.db`) | Cloud SQL (PostgreSQL) o Firestore para escrituras concurrentes y persistencia entre despliegues. |
| **Ingesta programada** | `python -m scripts.actualizar_feeds` (cron / manual) | Cloud Run Job + Cloud Scheduler cada 4–6 h actualizando la base central. |
| **Secretos y Auth** | Variables de entorno / HTTP Basic para `/admin` | Secret Manager + Firebase Auth / OIDC con roles (lector, editor, auditor PyME). |
| **Notificaciones** | Feed Atom (`/feed.xml`) | Web Push (PWA) y alertas por correo/Telegram/Slack ante eventos `ACTUAR_HOY`. |
| **Escalado** | `--max=1` (Starter Tier gratuito) | Upgrade de facturación → autoescalado horizontal (`--max-instances`), caché CDN (Cloud Armor / CDN) y observabilidad. |
