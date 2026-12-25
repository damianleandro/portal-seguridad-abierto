"""Configuración del portal, leída desde variables de entorno (sin secretos en Git)."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = Path(os.environ.get("PORTAL_DB_PATH", BASE_DIR / "data" / "portal_seguridad.db"))

# Fuentes primarias
KEV_URL = os.environ.get(
    "PORTAL_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
KEV_CATALOGO_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_API_URL = os.environ.get("PORTAL_EPSS_URL", "https://api.first.org/data/v1/epss")
NVD_DETALLE_URL = "https://nvd.nist.gov/vuln/detail/{cve}"

# Fuentes ampliadas: ENISA EUVD (UE), HIBP (brechas confirmadas + k-anonymity), Ransomware.live (deep web CTI), OSV.dev
EUVD_EXPLOITED_URL = os.environ.get(
    "PORTAL_EUVD_URL",
    "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities",
)
EUVD_DETALLE_URL = "https://euvd.enisa.europa.eu/vulnerability/{euvd_id}"
HIBP_BREACHES_URL = os.environ.get("PORTAL_HIBP_URL", "https://haveibeenpwned.com/api/v3/breaches")
HIBP_PWNED_PW_URL = os.environ.get("PORTAL_PWNED_PW_URL", "https://api.pwnedpasswords.com/range/{prefix}")
RANSOMWARE_LIVE_URL = os.environ.get(
    "PORTAL_RANSOMWARE_URL",
    "https://api.ransomware.live/v2/recentvictims",
)
OSV_QUERYBATCH_URL = os.environ.get("PORTAL_OSV_URL", "https://api.osv.dev/v1/querybatch")
DNS_DOH_URL = os.environ.get("PORTAL_DNS_DOH_URL", "https://dns.google/resolve")

# CORS para escalar a app móvil / frontend desacoplado (lista separada por comas)
CORS_ORIGINS = [o.strip() for o in os.environ.get("PORTAL_CORS_ORIGINS", "").split(",") if o.strip()]

# Matriz de impacto: umbral a partir del cual EPSS se considera "alto" (probabilidad 0..1)
EPSS_UMBRAL_ALTO = float(os.environ.get("PORTAL_EPSS_UMBRAL_ALTO", "0.1"))
CVSS_UMBRAL_GRAVE = 7.0

# Cuántos días se considera "reciente" una alta para la portada
DIAS_RECIENTE = int(os.environ.get("PORTAL_DIAS_RECIENTE", "30"))

# Acceso al área privada (editorial + análisis propios). Si no hay contraseña, el área queda deshabilitada.
ADMIN_USER = os.environ.get("PORTAL_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("PORTAL_ADMIN_PASSWORD", "")

HTTP_TIMEOUT = float(os.environ.get("PORTAL_HTTP_TIMEOUT", "30"))
USER_AGENT = "PortalSeguridadAbierto/0.2 (+https://github.com/damianleandro/portal-seguridad-abierto)"

# Tamaño máximo de reportes importados (bytes)
MAX_REPORTE_BYTES = int(os.environ.get("PORTAL_MAX_REPORTE_BYTES", str(20 * 1024 * 1024)))
