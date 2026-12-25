"""Generación de gráficos de datos e ilustraciones editoriales en SVG puro (0 dependencias, CSP-safe)."""
from __future__ import annotations

from html import escape

COLORES_NIVEL = {
    "ACTUAR_HOY": "#dc2626",
    "ACTUALIZAR_PRONTO": "#d97706",
    "INFORMATIVO": "#2563eb",
}

TEMAS_VISUALES: dict[str, dict[str, str]] = {
    "navegador": {"bg1": "#1d4ed8", "bg2": "#0ea5e9", "acento": "#dbeafe", "etiqueta": "NAVEGADORES"},
    "sistema_operativo": {"bg1": "#b91c1c", "bg2": "#f97316", "acento": "#fee2e2", "etiqueta": "SISTEMAS Y MÓVILES"},
    "mensajeria_oficina": {"bg1": "#0f766e", "bg2": "#14b8a6", "acento": "#ccfbf1", "etiqueta": "CORREO Y OFICINA"},
    "router_iot_vpn": {"bg1": "#7c2d12", "bg2": "#ea580c", "acento": "#ffedd5", "etiqueta": "ROUTERS Y VPN"},
    "ecosistema_software": {"bg1": "#4338ca", "bg2": "#6366f1", "acento": "#e0e7ff", "etiqueta": "SOFTWARE Y WEB"},
    "finanzas": {"bg1": "#15803d", "bg2": "#22c55e", "acento": "#dcfce7", "etiqueta": "FINANZAS"},
    "hibp": {"bg1": "#6d28d9", "bg2": "#a855f7", "acento": "#f3e8ff", "etiqueta": "BRECHA CONFIRMADA"},
    "otro": {"bg1": "#334155", "bg2": "#64748b", "acento": "#e2e8f0", "etiqueta": "EMPRESARIAL"},
}


def ilustracion_categoria_svg(categoria: str, origen: str = "kev", etiqueta_extra: str = "") -> str:
    """Devuelve un banner gráfico SVG editorial limpio para slides del carrusel o cabeceras."""
    clave = "hibp" if origen == "hibp" else categoria
    t = TEMAS_VISUALES.get(clave, TEMAS_VISUALES["otro"])
    gid = f"g-{clave}-{origen}"
    tag = escape(etiqueta_extra or t["etiqueta"])

    if clave == "navegador":
        icono = (
            '<circle cx="290" cy="86" r="44" fill="none" stroke="rgba(255,255,255,.32)" stroke-width="4"/>'
            '<ellipse cx="290" cy="86" rx="20" ry="44" fill="none" stroke="rgba(255,255,255,.32)" stroke-width="3"/>'
            '<line x1="246" y1="86" x2="334" y2="86" stroke="rgba(255,255,255,.32)" stroke-width="3"/>'
            '<circle cx="290" cy="86" r="10" fill="rgba(255,255,255,.85)"/>'
        )
    elif clave == "sistema_operativo":
        icono = (
            '<rect x="256" y="42" width="68" height="92" rx="12" fill="none" stroke="rgba(255,255,255,.45)" stroke-width="4"/>'
            '<line x1="278" y1="120" x2="302" y2="120" stroke="rgba(255,255,255,.7)" stroke-width="4" stroke-linecap="round"/>'
            '<path d="M290 64l18 8v14c0 12-8 22-18 25-10-3-18-13-18-25V72l18-8z" fill="rgba(255,255,255,.85)"/>'
        )
    elif clave == "router_iot_vpn":
        icono = (
            '<rect x="244" y="96" width="92" height="32" rx="8" fill="none" stroke="rgba(255,255,255,.55)" stroke-width="4"/>'
            '<path d="M266 84a34 34 0 0 1 48 0M276 92a20 20 0 0 1 28 0" fill="none" stroke="rgba(255,255,255,.8)" stroke-width="4" stroke-linecap="round"/>'
            '<circle cx="264" cy="112" r="4" fill="#fff"/><circle cx="280" cy="112" r="4" fill="#fff"/>'
        )
    elif clave == "hibp":
        icono = (
            '<ellipse cx="290" cy="60" rx="38" ry="12" fill="none" stroke="rgba(255,255,255,.65)" stroke-width="4"/>'
            '<path d="M252 60v50c0 7 17 12 38 12s38-5 38-12V60" fill="none" stroke="rgba(255,255,255,.55)" stroke-width="4"/>'
            '<path d="M252 85c0 7 17 12 38 12s38-5 38-12" fill="none" stroke="rgba(255,255,255,.45)" stroke-width="3"/>'
        )
    else:
        icono = (
            '<path d="M290 42l44 18v34c0 28-19 50-44 58-25-8-44-30-44-58V60l44-18z" '
            'fill="none" stroke="rgba(255,255,255,.5)" stroke-width="4"/>'
            '<path d="M276 90l10 10 20-22" fill="none" stroke="rgba(255,255,255,.9)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
        )

    return (
        f'<svg class="ilustracion-svg" viewBox="0 0 360 160" role="img" aria-label="Ilustración {tag}">'
        f'<defs><linearGradient id="{gid}" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0%" stop-color="{t["bg1"]}"/><stop offset="100%" stop-color="{t["bg2"]}"/>'
        f'</linearGradient></defs>'
        f'<rect width="360" height="160" rx="12" fill="url(#{gid})"/>'
        f'<circle cx="48" cy="140" r="72" fill="rgba(255,255,255,.07)"/>'
        f'<circle cx="330" cy="24" r="56" fill="rgba(255,255,255,.08)"/>'
        f'{icono}'
        f'<rect x="20" y="20" width="164" height="24" rx="12" fill="rgba(15,23,42,.32)"/>'
        f'<text x="32" y="36" fill="#fff" font-size="11" font-weight="700" font-family="system-ui,sans-serif" letter-spacing="0.8">{tag}</text>'
        f'</svg>'
    )


def donut_niveles_svg(conteos: dict[str, int]) -> str:
    """Donut SVG con distribución de alertas recientes por nivel de urgencia."""
    hoy = int(conteos.get("ACTUAR_HOY", 0))
    pronto = int(conteos.get("ACTUALIZAR_PRONTO", 0))
    info = int(conteos.get("INFORMATIVO", 0))
    total = hoy + pronto + info
    circ = 2 * 3.14159265 * 48  # r=48 -> 301.59
    if total == 0:
        arcos = f'<circle cx="64" cy="64" r="48" fill="none" stroke="var(--borde)" stroke-width="14"/>'
    else:
        segmentos = [
            (hoy, COLORES_NIVEL["ACTUAR_HOY"]),
            (pronto, COLORES_NIVEL["ACTUALIZAR_PRONTO"]),
            (info, COLORES_NIVEL["INFORMATIVO"]),
        ]
        offset = 0.0
        partes = []
        for val, color in segmentos:
            if val <= 0:
                continue
            largo = (val / total) * circ
            partes.append(
                f'<circle cx="64" cy="64" r="48" fill="none" stroke="{color}" stroke-width="14" '
                f'stroke-dasharray="{largo:.2f} {circ - largo:.2f}" stroke-dashoffset="{-offset:.2f}" '
                f'transform="rotate(-90 64 64)"/>'
            )
            offset += largo
        arcos = "".join(partes)

    return (
        f'<svg class="donut-svg" viewBox="0 0 128 128" role="img" '
        f'aria-label="Distribución de alertas: {hoy} actuar hoy, {pronto} actualizar pronto, {info} prevención">'
        f'<circle cx="64" cy="64" r="48" fill="none" stroke="var(--borde)" stroke-width="14" opacity="0.35"/>'
        f'{arcos}'
        f'<text x="64" y="61" text-anchor="middle" fill="var(--texto)" font-size="22" font-weight="800" font-family="system-ui,sans-serif">{total}</text>'
        f'<text x="64" y="77" text-anchor="middle" fill="var(--suave)" font-size="10" font-weight="600" font-family="system-ui,sans-serif">ÚLTIMOS 30 DÍAS</text>'
        f'</svg>'
    )


def barras_horizontales_svg(items: list[tuple[str, int]], color: str = "#2563eb", titulo: str = "Gráfico") -> str:
    """Gráfico de barras horizontales SVG responsivo (hasta 6 elementos)."""
    datos = [(str(k), int(v)) for k, v in items[:6] if int(v) > 0]
    if not datos:
        return '<p class="vacio">Sin datos suficientes para graficar.</p>'
    max_v = max(v for _, v in datos)
    alto_fila = 30
    alto = len(datos) * alto_fila + 10
    barras = []
    for idx, (label, val) in enumerate(datos):
        y = idx * alto_fila + 6
        etiqueta = escape(label[:22] + ("…" if len(label) > 22 else ""))
        ancho = max(8, int((val / max_v) * 195))
        barras.append(
            f'<text x="0" y="{y + 15}" fill="var(--texto)" font-size="11.5" font-weight="600" font-family="system-ui,sans-serif">{etiqueta}</text>'
            f'<rect x="135" y="{y + 4}" width="195" height="14" rx="7" fill="var(--borde)" opacity="0.4"/>'
            f'<rect x="135" y="{y + 4}" width="{ancho}" height="14" rx="7" fill="{color}"/>'
            f'<text x="{141 + ancho}" y="{y + 15}" fill="var(--suave)" font-size="11" font-weight="700" font-family="system-ui,sans-serif">{val}</text>'
        )
    return (
        f'<svg class="barras-svg" viewBox="0 0 370 {alto}" role="img" aria-label="{escape(titulo)}">'
        + "".join(barras)
        + "</svg>"
    )
