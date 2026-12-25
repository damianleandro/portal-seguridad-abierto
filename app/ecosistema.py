"""Catálogo verificado de repositorios Open Source (GitHub) integrados o compatibles.

Métricas verificadas vía API oficial de GitHub (diciembre 2026): solo proyectos activos,
con alta adopción y licencias abiertas claras.
"""
from __future__ import annotations

ECOSISTEMA: list[dict] = [
    {
        "categoria": "Inteligencia de amenazas y Deep Web",
        "repos": [
            {
                "nombre": "OpenCTI-Platform/opencti",
                "url": "https://github.com/OpenCTI-Platform/opencti",
                "estrellas": "10.6k ★",
                "licencia": "Apache-2.0",
                "estado": "Compatible (STIX 2.1)",
                "rol": "Plataforma abierta de ciberinteligencia para correlacionar campañas, actores y técnicas MITRE ATT&CK.",
            },
            {
                "nombre": "MISP/MISP",
                "url": "https://github.com/MISP/MISP",
                "estrellas": "6.8k ★",
                "licencia": "AGPL-3.0",
                "estado": "Compatible (Feeds/IOCs)",
                "rol": "Intercambio estructurado de indicadores de compromiso y alertas entre equipos CERT/CSIRT.",
            },
            {
                "nombre": "vulnerability-lookup/vulnerability-lookup",
                "url": "https://github.com/vulnerability-lookup/vulnerability-lookup",
                "estrellas": "643 ★ (CIRCL oficial)",
                "licencia": "AGPL-3.0",
                "estado": "Integrado (KEV/EPSS/EUVD)",
                "rol": "Correlación abierta de CVEs, KEV, EPSS, ENISA EUVD y avistamientos en tiempo real.",
            },
            {
                "nombre": "JMousqueton/ransomware.live",
                "url": "https://github.com/JMousqueton/ransomware.live",
                "estrellas": "386 ★ (API activa)",
                "licencia": "Unlicense",
                "estado": "Conectado en vivo",
                "rol": "Monitoreo legal de sitios de extorsión de grupos ransomware en la deep/dark web (API v2 integrada en /deepweb).",
            },
            {
                "nombre": "smicallef/spiderfoot",
                "url": "https://github.com/smicallef/spiderfoot",
                "estrellas": "25.8k ★",
                "licencia": "MIT",
                "estado": "Referencia OSINT / Deep Web",
                "rol": "Automatización OSINT con módulos de exposición de dominios, filtraciones y búsqueda en Tor.",
            },
            {
                "nombre": "laramies/theHarvester",
                "url": "https://github.com/laramies/theHarvester",
                "estrellas": "18.7k ★",
                "licencia": "GPL-2.0",
                "estado": "Referencia OSINT autorizado",
                "rol": "Descubrimiento de superficie de exposición (subdominios, correos públicos) sobre activos propios.",
            },
            {
                "nombre": "ahmia/ahmia-site",
                "url": "https://github.com/ahmia/ahmia-site",
                "estrellas": "812 ★",
                "licencia": "BSD-3-Clause",
                "estado": "Referencia investigación Tor",
                "rol": "Buscador abierto y filtrado de servicios .onion para investigación defensiva en la red Tor.",
            },
        ],
    },
    {
        "categoria": "Autoauditoría, dependencias, código y secretos",
        "repos": [
            {
                "nombre": "aquasecurity/trivy",
                "url": "https://github.com/aquasecurity/trivy",
                "estrellas": "41.3k ★",
                "licencia": "Apache-2.0",
                "estado": "Importador integrado",
                "rol": "Escaneo integral de vulnerabilidades, contenedores, IaC, SBOM y secretos.",
            },
            {
                "nombre": "gitleaks/gitleaks",
                "url": "https://github.com/gitleaks/gitleaks",
                "estrellas": "32.1k ★",
                "licencia": "MIT",
                "estado": "Importador integrado",
                "rol": "Detección rápida de credenciales filtradas en repositorios Git (sin guardar secretos en el portal).",
            },
            {
                "nombre": "trufflesecurity/trufflehog",
                "url": "https://github.com/trufflesecurity/trufflehog",
                "estrellas": "30.3k ★",
                "licencia": "AGPL-3.0",
                "estado": "Importador integrado",
                "rol": "Detección y verificación de vigencia de credenciales filtradas en repositorios y almacenamiento.",
            },
            {
                "nombre": "semgrep/semgrep",
                "url": "https://github.com/semgrep/semgrep",
                "estrellas": "18.5k ★",
                "licencia": "LGPL-2.1",
                "estado": "Importador integrado",
                "rol": "Análisis estático de código fuente (SAST) ligero y multilenguaje para detectar fallos de lógica.",
            },
            {
                "nombre": "google/osv-scanner",
                "url": "https://github.com/google/osv-scanner",
                "estrellas": "11.8k ★",
                "licencia": "Apache-2.0",
                "estado": "Importador + API OSV.dev en vivo",
                "rol": "Auditoría de dependencias (npm, PyPI, Go, Docker) con base abierta OSV.dev.",
            },
        ],
    },
    {
        "categoria": "Verificación web, detección y consola unificada",
        "repos": [
            {
                "nombre": "projectdiscovery/nuclei",
                "url": "https://github.com/projectdiscovery/nuclei",
                "estrellas": "34.0k ★",
                "licencia": "MIT",
                "estado": "Importador integrado",
                "rol": "Motor rápido de verificación web/API basado en plantillas YAML para activos propios o autorizados.",
            },
            {
                "nombre": "projectdiscovery/nuclei-templates",
                "url": "https://github.com/projectdiscovery/nuclei-templates",
                "estrellas": "13.6k ★",
                "licencia": "MIT",
                "estado": "Compatible con Nuclei",
                "rol": "Plantillas comunitarias actualizadas a diario para detectar CVEs recientes y malas configuraciones.",
            },
            {
                "nombre": "wazuh/wazuh",
                "url": "https://github.com/wazuh/wazuh",
                "estrellas": "18.4k ★",
                "licencia": "GPL-2.0",
                "estado": "Referencia SIEM / XDR",
                "rol": "Plataforma unificada de monitoreo de endpoints, integridad de archivos y detección de intrusiones.",
            },
            {
                "nombre": "DefectDojo/django-DefectDojo",
                "url": "https://github.com/DefectDojo/django-DefectDojo",
                "estrellas": "5.4k ★",
                "licencia": "BSD-3-Clause",
                "estado": "Exportación JSON integrada",
                "rol": "Consola unificada de gestión de vulnerabilidades; el portal exporta hallazgos en formato Generic Findings.",
            },
        ],
    },
]
