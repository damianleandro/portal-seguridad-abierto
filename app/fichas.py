"""Generación de fichas en lenguaje cotidiano (skill publicar-portal-referencia).

Cada ficha responde: ¿Qué pasó? · ¿Te afecta? · ¿Qué hacer ahora? + datos técnicos y fuente oficial.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from . import config

_URL_RE = re.compile(r"https://[^\s;,)]+")

# Pasos concretos por categoría, pensados para personas no técnicas.
PASOS_POR_CATEGORIA: dict[str, list[str]] = {
    "navegador": [
        "Abrí el navegador, andá a Configuración › Ayuda / Acerca de y dejá que se actualice.",
        "Cerrá y volvé a abrir el navegador para que la actualización se aplique.",
    ],
    "sistema_operativo": [
        "Instalá ya las actualizaciones pendientes del sistema (Windows Update, Ajustes › Actualización de software en iPhone/Mac, o Ajustes › Sistema en Android).",
        "Reiniciá el equipo o el celular después de actualizar.",
    ],
    "mensajeria_oficina": [
        "Actualizá la app (o el paquete de Office) desde la tienda oficial o el actualizador del fabricante.",
        "No abras adjuntos ni enlaces inesperados aunque parezcan de contactos conocidos.",
    ],
    "router_iot_vpn": [
        "Entrá al panel del equipo (router, cámara, NAS o VPN) y aplicá la última actualización de firmware del fabricante.",
        "Cambiá la contraseña de administración por una larga y única, y desactivá el acceso remoto si no lo usás.",
    ],
    "ecosistema_software": [
        "Actualizá el componente afectado (núcleo, plugin, imagen o paquete) a la versión corregida indicada por el fabricante.",
        "Si administrás un sitio o repositorio, revisá cuentas y accesos recientes en busca de actividad extraña.",
    ],
    "finanzas": [
        "Actualizá la app del banco o billetera solo desde la tienda oficial.",
        "Revisá los últimos movimientos y activá alertas de transacciones y verificación en dos pasos.",
    ],
    "otro": [
        "Si tu organización usa este producto, avisá hoy al responsable de sistemas o al proveedor.",
        "Aplicá el parche o la mitigación oficial del fabricante (ver enlaces de la fuente).",
    ],
}

AFECTA_POR_CATEGORIA: dict[str, str] = {
    "navegador": "Cualquier persona que navegue con {producto} sin la última actualización.",
    "sistema_operativo": "Equipos o celulares con {producto} que no tengan las actualizaciones recientes instaladas.",
    "mensajeria_oficina": "Personas y equipos de trabajo que usan {producto}.",
    "router_iot_vpn": "Hogares y pymes con equipos {proveedor} ({producto}) conectados a Internet.",
    "ecosistema_software": "Sitios, proyectos o servidores que usan {producto}.",
    "finanzas": "Usuarios de {producto}.",
    "otro": "Organizaciones que usan {producto} de {proveedor} (producto de uso empresarial o de nicho).",
}

DATOS_HIBP_ES: dict[str, str] = {
    "Email addresses": "correos electrónicos",
    "Passwords": "contraseñas",
    "Phone numbers": "teléfonos",
    "Names": "nombres completos",
    "Physical addresses": "direcciones postales",
    "Dates of birth": "fechas de nacimiento",
    "Usernames": "nombres de usuario",
    "IP addresses": "direcciones IP",
    "Credit cards": "tarjetas de crédito",
    "Financial transactions": "movimientos financieros",
    "Government issued IDs": "documentos de identidad",
    "Social security numbers": "números de identificación fiscal",
    "Security questions and answers": "preguntas de seguridad",
    "Auth tokens": "tokens de sesión",
}


def extraer_urls(texto: str | None) -> list[str]:
    """Devuelve URLs https únicas en orden de aparición (solo esquema https)."""
    if not texto:
        return []
    vistas: list[str] = []
    for url in _URL_RE.findall(texto):
        url = url.rstrip(".")
        if urlparse(url).netloc and url not in vistas:
            vistas.append(url)
    return vistas


def url_segura(url: str | None) -> bool:
    if not url:
        return False
    p = urlparse(url.strip())
    return p.scheme == "https" and bool(p.netloc)


def titulo_kev(proveedor: str, producto: str, masiva: bool) -> str:
    nombre = producto if proveedor.lower() in producto.lower() else f"{proveedor} {producto}"
    if masiva:
        return f"{nombre}: falla que ya se está aprovechando — actualizá"
    return f"{nombre}: falla aprovechada activamente en entornos empresariales"


def ficha_kev(v: dict, categoria: str, masiva: bool) -> dict:
    """Construye los campos editoriales de una ficha a partir de una entrada del catálogo CISA KEV."""
    proveedor = (v.get("vendorProject") or "").strip()
    producto = (v.get("product") or "").strip()
    cve = v["cveID"].strip()
    ransomware = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"

    que_paso = (
        f"La agencia de ciberseguridad de EE. UU. (CISA) confirmó que atacantes están aprovechando "
        f"una falla de seguridad en {producto} de {proveedor}. "
        "No es un riesgo teórico: hay ataques reales en curso."
    )
    if ransomware:
        que_paso += " Además, se usó en campañas de ransomware (secuestro de datos)."

    te_afecta = [AFECTA_POR_CATEGORIA.get(categoria, AFECTA_POR_CATEGORIA["otro"]).format(
        producto=producto, proveedor=proveedor)]
    if not masiva:
        te_afecta.append("Si solo usás el celular y la computadora en casa, probablemente no te afecte directamente.")

    que_hacer = list(PASOS_POR_CATEGORIA.get(categoria, PASOS_POR_CATEGORIA["otro"]))

    referencias = [u for u in extraer_urls(v.get("notes")) if url_segura(u)]
    nvd = config.NVD_DETALLE_URL.format(cve=cve)
    if nvd not in referencias:
        referencias.append(nvd)

    return {
        "titulo": titulo_kev(proveedor, producto, masiva),
        "que_paso": que_paso,
        "te_afecta": te_afecta,
        "que_hacer": que_hacer,
        "referencias": referencias,
        "fuente_oficial_url": config.KEV_CATALOGO_URL,
        "ransomware": ransomware,
    }


def ficha_euvd(item: dict, proveedor: str, producto: str, cve: str | None, categoria: str, masiva: bool) -> dict:
    """Construye una ficha a partir de la base europea de vulnerabilidades explotadas (ENISA EUVD)."""
    euvd_id = item["id"].strip()
    etiqueta_prod = f"{proveedor} {producto}".strip() or euvd_id
    que_paso = (
        f"La Agencia de Ciberseguridad de la Unión Europea (ENISA) registró explotación activa de una "
        f"vulnerabilidad en {etiqueta_prod} ({euvd_id}). Hay ataques reales confirmados."
    )
    te_afecta = [AFECTA_POR_CATEGORIA.get(categoria, AFECTA_POR_CATEGORIA["otro"]).format(
        producto=producto or etiqueta_prod, proveedor=proveedor or "el fabricante")]
    if not masiva:
        te_afecta.append("Si solo usás equipos personales en casa, es poco probable que te afecte directamente.")
    que_hacer = list(PASOS_POR_CATEGORIA.get(categoria, PASOS_POR_CATEGORIA["otro"]))
    referencias = [u for u in extraer_urls(item.get("references")) if url_segura(u)]
    if cve:
        nvd = config.NVD_DETALLE_URL.format(cve=cve)
        if nvd not in referencias:
            referencias.append(nvd)
    return {
        "titulo": titulo_kev(proveedor or "ENISA", producto or euvd_id, masiva),
        "que_paso": que_paso,
        "te_afecta": te_afecta,
        "que_hacer": que_hacer,
        "referencias": referencias[:8],
        "fuente_oficial_url": config.EUVD_DETALLE_URL.format(euvd_id=euvd_id),
    }


def ficha_hibp(b: dict) -> dict:
    """Construye una ficha clara para una brecha de datos confirmada (Have I Been Pwned)."""
    titulo_srv = (b.get("Title") or b.get("Name") or "Servicio").strip()
    dominio = (b.get("Domain") or "").strip()
    cuentas = int(b.get("PwnCount") or 0)
    clases_raw = b.get("DataClasses") or []
    clases_es = [DATOS_HIBP_ES.get(c, c) for c in clases_raw[:6]]
    expuso_clave = any("password" in c.lower() or "token" in c.lower() for c in clases_raw)
    expuso_finanzas = any("credit" in c.lower() or "bank" in c.lower() or "financial" in c.lower() for c in clases_raw)

    cuentas_fmt = f"{cuentas:,}".replace(",", ".")
    resumen_datos = ", ".join(clases_es) if clases_es else "datos de cuentas"
    que_paso = (
        f"Se confirmó una filtración de datos en {titulo_srv}"
        + (f" ({dominio})" if dominio else "")
        + f" que expuso {cuentas_fmt} registros, incluyendo {resumen_datos}."
    )
    te_afecta = [
        f"Personas que alguna vez crearon una cuenta o dejaron sus datos en {titulo_srv}"
        + (f" ({dominio})." if dominio else "."),
    ]
    if expuso_clave:
        te_afecta.append("Especialmente riesgoso si repetías la misma contraseña en otros sitios.")

    que_hacer = [
        f"Si tenías cuenta en {titulo_srv}, cambiá la contraseña y revisá si usabas esa misma clave en otro servicio.",
        "Activá la verificación en dos pasos (2FA) en tu correo y en tus cuentas importantes.",
        "Desconfiá de correos o SMS que usen tus datos personales filtrados para pedirte pagos o códigos (phishing dirigido).",
    ]
    if expuso_finanzas:
        que_hacer.insert(0, "Revisá los movimientos de tu tarjeta/banco y activá alertas de consumo.")

    disclosure = (b.get("DisclosureUrl") or "").strip()
    fuente = disclosure if url_segura(disclosure) else "https://haveibeenpwned.com/PwnedWebsites"
    refs = ["https://haveibeenpwned.com/PwnedWebsites"]
    if url_segura(disclosure) and disclosure not in refs:
        refs.insert(0, disclosure)

    return {
        "titulo": f"Filtración confirmada en {titulo_srv}: {cuentas_fmt} cuentas expuestas",
        "que_paso": que_paso,
        "te_afecta": te_afecta,
        "que_hacer": que_hacer,
        "referencias": refs,
        "fuente_oficial_url": fuente,
        "masiva_critica": cuentas >= 100_000 and (expuso_clave or expuso_finanzas),
        "grave": cuentas >= 50_000 or expuso_clave or expuso_finanzas,
    }
