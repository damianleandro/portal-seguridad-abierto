"""Clasificación según la matriz de impacto cotidiano (docs/fuentes_y_condiciones_monitoreo.md)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import config

NIVELES = ("ACTUAR_HOY", "ACTUALIZAR_PRONTO", "INFORMATIVO")

ETIQUETAS_NIVEL = {
    "ACTUAR_HOY": "ACTUAR HOY",
    "ACTUALIZAR_PRONTO": "ACTUALIZAR PRONTO",
    "INFORMATIVO": "PREVENCIÓN",
}


@dataclass(frozen=True)
class Categoria:
    clave: str
    nombre: str
    masiva: bool
    patron: re.Pattern[str]


def _p(*palabras: str) -> re.Pattern[str]:
    return re.compile(r"\b(?:" + "|".join(palabras) + r")\b", re.IGNORECASE)


# El orden importa: la primera coincidencia define la categoría.
CATEGORIAS: tuple[Categoria, ...] = (
    Categoria("navegador", "Navegadores web", True,
              _p(r"chrom(?:e|ium)", "firefox", "safari", "webkit", r"edge", r"internet explorer", "mshtml", "opera")),
    Categoria("mensajeria_oficina", "Mensajería, correo y oficina", True,
              _p("whatsapp", "telegram", "signal", "outlook", "office", "word", "excel", "powerpoint",
                 "thunderbird", "gmail", r"google workspace", r"microsoft 365", "exchange", "sharepoint",
                 "roundcube", "zimbra", "teams", "zoom", "acrobat", r"acrobat reader", r"reader and acrobat")),
    Categoria("sistema_operativo", "Sistemas operativos y celulares", True,
              _p("windows", "win32k", "macos", "ios", "ipados", "watchos", "android", "pixel",
                 r"mobile devices", r"linux kernel", r"apple multiple products", "kernel",
                 r"qualcomm multiple chipsets", r"mali graphics processing unit")),
    Categoria("router_iot_vpn", "Routers, cámaras, NAS y VPN", True,
              _p(r"routers?", r"firewalls?", "cpe", "nas", r"network-attached storage", r"cameras?", r"ip camera",
                 "hikvision", "dahua", r"d-link", r"tp-link", "netgear", "zyxel", "mikrotik", "tenda", "draytek",
                 "fortios", "fortigate", "fortiproxy", r"connect secure", r"pulse connect secure", "globalprotect",
                 "sonicwall", "vpn", "asus", "linksys", "ubiquiti")),
    Categoria("ecosistema_software", "Ecosistemas de software y sitios web", True,
              _p("wordpress", "joomla", "drupal", "docker", "github", "npm", r"node\.?js", "pypi", "python",
                 "jenkins", "gitlab")),
    Categoria("finanzas", "Apps bancarias y billeteras virtuales", True,
              _p(r"bank(?:ing)?", "banco", "wallet", "billetera", "mercado pago", "paypal")),
    Categoria("otro", "Otros productos (empresas / nicho)", False, re.compile(r"(?!x)x")),
)

CATEGORIAS_POR_CLAVE = {c.clave: c for c in CATEGORIAS}


def detectar_categoria(*textos: str | None) -> Categoria:
    texto = " ".join(t for t in textos if t)
    for cat in CATEGORIAS:
        if cat.patron.search(texto):
            return cat
    return CATEGORIAS_POR_CLAVE["otro"]


def epss_alto(epss: float | None) -> bool:
    return epss is not None and epss >= config.EPSS_UMBRAL_ALTO


def calcular_nivel(
    *,
    explotacion_activa: str,
    categoria: str,
    cvss: float | None = None,
    epss: float | None = None,
    filtracion_masiva: bool = False,
) -> str:
    """Aplica la matriz de impacto cotidiano.

    - ACTUAR_HOY: explotación activa confirmada en tecnología masiva, o filtración masiva de credenciales.
    - ACTUALIZAR_PRONTO: CVSS ≥ 7 o EPSS alto, o explotación activa en producto de nicho/empresa.
    - INFORMATIVO: el resto (estafas, prevención, lecciones técnicas).
    """
    masiva = CATEGORIAS_POR_CLAVE.get(categoria, CATEGORIAS_POR_CLAVE["otro"]).masiva
    activa = explotacion_activa == "sí"
    if (activa and masiva) or filtracion_masiva:
        return "ACTUAR_HOY"
    if activa or (cvss is not None and cvss >= config.CVSS_UMBRAL_GRAVE) or epss_alto(epss):
        return "ACTUALIZAR_PRONTO"
    return "INFORMATIVO"


PAISES_CATALOGO: tuple[tuple[str, str], ...] = (
    ("GLOBAL", "🌍 Global"),
    ("EU", "🇪🇺 Unión Europea"),
    ("ES", "🇪🇸 España"),
    ("AR", "🇦🇷 Argentina"),
    ("MX", "🇲🇽 México"),
    ("CO", "🇨🇴 Colombia"),
    ("CL", "🇨🇱 Chile"),
    ("PE", "🇵🇪 Perú"),
    ("UY", "🇺🇾 Uruguay"),
    ("BR", "🇧🇷 Brasil"),
    ("LATAM", "🌎 Latinoamérica"),
    ("US", "🇺🇸 Estados Unidos"),
    ("FR", "🇫🇷 Francia"),
    ("DE", "🇩🇪 Alemania"),
    ("GB", "🇬🇧 Reino Unido"),
    ("IT", "🇮🇹 Italia"),
    ("CA", "🇨🇦 Canadá"),
    ("AU", "🇦🇺 Australia"),
    ("JP", "🇯🇵 Japón"),
)

PAISES_POR_CODIGO: dict[str, str] = dict(PAISES_CATALOGO)
PAISES_LATAM: tuple[str, ...] = (
    "AR", "MX", "CO", "CL", "PE", "UY", "BR", "EC", "VE", "CR", "PA", "DO", "GT", "PY", "BO", "LATAM",
)

_TLD_PAIS: dict[str, str] = {
    ".es": "ES", ".ar": "AR", ".mx": "MX", ".co": "CO", ".cl": "CL", ".pe": "PE", ".uy": "UY",
    ".br": "BR", ".fr": "FR", ".de": "DE", ".uk": "GB", ".it": "IT", ".ca": "CA", ".au": "AU",
    ".jp": "JP", ".us": "US", ".gov": "US", ".eu": "EU",
}

_PATRONES_PAIS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:spain|spanish|españa|español[ae]?)\b", re.IGNORECASE), "ES"),
    (re.compile(r"\b(?:argentin[ao]|buenos aires)\b", re.IGNORECASE), "AR"),
    (re.compile(r"\b(?:mexico|méxico|mexican[ao]?)\b", re.IGNORECASE), "MX"),
    (re.compile(r"\b(?:colombia|colombian[ao]?)\b", re.IGNORECASE), "CO"),
    (re.compile(r"\b(?:chile|chilen[ao]?)\b", re.IGNORECASE), "CL"),
    (re.compile(r"\b(?:brazil|brasil|brazilian)\b", re.IGNORECASE), "BR"),
    (re.compile(r"\b(?:france|french|francia)\b", re.IGNORECASE), "FR"),
    (re.compile(r"\b(?:germany|german|alemania)\b", re.IGNORECASE), "DE"),
    (re.compile(r"\b(?:united kingdom|british|reino unido)\b", re.IGNORECASE), "GB"),
    (re.compile(r"\b(?:italy|italian|italia)\b", re.IGNORECASE), "IT"),
    (re.compile(r"\b(?:canada|canadian|canadá)\b", re.IGNORECASE), "CA"),
    (re.compile(r"\b(?:australia|australian)\b", re.IGNORECASE), "AU"),
    (re.compile(r"\b(?:japan|japanese|japón)\b", re.IGNORECASE), "JP"),
    (re.compile(r"\b(?:united states|u\.s\.|american)\b", re.IGNORECASE), "US"),
    (re.compile(r"\b(?:european union|enisa|unión europea)\b", re.IGNORECASE), "EU"),
)


def detectar_pais(dominio: str | None = None, texto: str | None = None, defecto: str = "GLOBAL") -> str:
    """Determina código de país/región por ccTLD del dominio o mención explícita en la descripción."""
    dom = (dominio or "").strip().lower().rstrip(".")
    for sufijo, cod in _TLD_PAIS.items():
        if dom.endswith(sufijo):
            return cod
    if texto:
        for patron, cod in _PATRONES_PAIS:
            if patron.search(texto):
                return cod
    return defecto

