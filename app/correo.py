"""Analizador privado de correos electrónicos sospechosos (phishing / spoofing).

No almacena ningún correo ni cabecera: todo se analiza en memoria y devuelve:
- Veredicto claro (ALTO_RIESGO | SOSPECHOSO | BAJO_RIESGO) y puntaje 0..100.
- Validación de cabeceras de autenticación (SPF, DKIM, DMARC) y discrepancias From / Reply-To / Return-Path.
- Análisis de enlaces (HTTP sin cifrar, IPs literales, acortadores, punycode xn--, arroba en URL, TLDs de abuso).
- Señales de ingeniería social / urgencia en español y adjuntos peligrosos.
"""
from __future__ import annotations

import email
import re
from email.utils import parseaddr
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

ACORTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "shorturl.at",
    "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "tiny.cc", "goo.gl",
}
TLDS_RIESGO = {".top", ".xyz", ".click", ".info", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".work", ".icu"}
ADJUNTOS_PELIGROSOS = re.compile(
    r"\b[\w.-]+\.(?:exe|scr|js|jse|vbs|bat|cmd|ps1|iso|img|lnk|hta|docm|xlsm|pptm|html|htm)\b",
    re.IGNORECASE,
)

PATRONES_URGENCIA: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"(?i)(?:cuenta|acceso|tarjeta)\s+(?:ser[áa]\s+)?(?:bloquead[ao]|suspendid[ao]|cerrad[ao])"),
     "Amenaza de bloqueo o suspensión de cuenta.", 20),
    (re.compile(r"(?i)(?:en\s+(?:las\s+pr[óo]ximas\s+)?(?:24|48)\s*h|inmediatamente|urgente|acci[óo]n\s+requerida|hoy\s+mismo)"),
     "Presión de tiempo o urgencia artificial.", 15),
    (re.compile(r"(?i)(?:verifi(?:que|c[áa])|confirm[ae]|actualic[ae])\s+(?:su|tu)\s+(?:identidad|cuenta|contrase[ñn]a|datos|tarjeta)"),
     "Solicitud de verificar identidad, contraseña o datos bancarios.", 22),
    (re.compile(r"(?i)(?:cambio\s+de\s+(?:iban|cuenta\s+bancaria|cbu)|nueva\s+cuenta\s+para\s+transferir|factura\s+(?:vencida|pendiente|adjunta))"),
     "Posible fraude de factura o cambio de cuenta bancaria (BEC / fraude del CEO).", 20),
    (re.compile(r"(?i)(?:c[óo]digo\s+de\s+(?:6\s+d[íi]gitos|verificaci[óo]n|seguridad)|paquete\s+retenido|aduanas)"),
     "Señuelo habitual de robo de códigos 2FA o paquetería falsa.", 18),
)


def _dominio_email(valor: str) -> str:
    _, addr = parseaddr(valor or "")
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower()
    return ""


def analizar_correo(*, remitente: str = "", asunto: str = "", cuerpo: str = "", cabeceras_raw: str = "") -> dict:
    """Analiza un correo a partir de cabeceras completas (.eml) y/o campos separados."""
    senales: list[dict] = []
    riesgo = 0

    def sumar(nivel: str, categoria: str, detalle: str, puntos: int) -> None:
        nonlocal riesgo
        riesgo += puntos
        senales.append({"nivel": nivel, "categoria": categoria, "detalle": detalle})

    # 1. Parsear cabeceras si se pegó el mensaje original / .eml
    auth_info = {"spf": "sin_dato", "dkim": "sin_dato", "dmarc": "sin_dato"}
    texto_analisis = "\n".join(p for p in (asunto, cuerpo) if p)

    if cabeceras_raw.strip():
        msg = email.message_from_string(cabeceras_raw.strip())
        hdr_from = msg.get("From") or remitente
        hdr_reply = msg.get("Reply-To") or ""
        hdr_return = msg.get("Return-Path") or ""
        hdr_subject = msg.get("Subject") or asunto
        if not texto_analisis and msg.is_multipart():
            partes = [
                p.get_payload(decode=True).decode(errors="ignore")
                for p in msg.walk()
                if p.get_content_type() == "text/plain" and p.get_payload(decode=True)
            ]
            texto_analisis = f"{hdr_subject}\n" + "\n".join(partes)
        elif not texto_analisis:
            payload = msg.get_payload(decode=True)
            texto_analisis = f"{hdr_subject}\n" + (payload.decode(errors="ignore") if payload else str(msg.get_payload() or ""))

        dom_from = _dominio_email(hdr_from)
        dom_reply = _dominio_email(hdr_reply)
        dom_return = _dominio_email(hdr_return)

        if dom_from and dom_reply and dom_from != dom_reply:
            sumar("ALTA", "Suplantación",
                  f"El remitente visible ({dom_from}) no coincide con Reply-To ({dom_reply}).", 25)
        if dom_from and dom_return and dom_from != dom_return and not dom_return.endswith("." + dom_from):
            sumar("MEDIA", "Remitente técnico",
                  f"El dominio técnico Return-Path ({dom_return}) difiere del remitente visible ({dom_from}).", 15)

        auth_headers = " ".join(msg.get_all("Authentication-Results") or [])
        if auth_headers:
            for proto in ("spf", "dkim", "dmarc"):
                m = re.search(rf"(?i)\b{proto}=(pass|fail|softfail|none|temperror|permerror)", auth_headers)
                if m:
                    estado = m.group(1).lower()
                    auth_info[proto] = estado
                    if estado in ("fail", "softfail"):
                        sumar("ALTA", f"Autenticación {proto.upper()}",
                              f"La verificación {proto.upper()} falló ({estado}): fuerte indicio de remitente falsificado.", 28)
                    elif estado == "none":
                        sumar("MEDIA", f"Autenticación {proto.upper()}",
                              f"El correo no trae firma/política {proto.upper()} válida ({estado}).", 8)
    else:
        dom_from = _dominio_email(remitente)

    if dom_from and "xn--" in dom_from:
        sumar("ALTA", "Dominio homógrafo",
              f"El dominio remitente usa Punycode ({dom_from}), técnica frecuente para imitar marcas con letras parecidas.", 30)

    # 2. Inspección de enlaces (URLs)
    urls = list(dict.fromkeys(URL_RE.findall(texto_analisis)))[:20]
    urls_analizadas: list[dict] = []
    for raw_u in urls:
        u = raw_u.rstrip(".,;:)")
        p = urlparse(u)
        host = (p.hostname or "").lower()
        alertas_u: list[str] = []
        if p.scheme == "http":
            alertas_u.append("sin cifrar (HTTP)")
            sumar("MEDIA", "Enlace sin cifrar", f"El enlace apunta a HTTP sin cifrar ({host or u[:40]}).", 12)
        if "@" in p.netloc:
            alertas_u.append("contiene '@' engañoso")
            sumar("ALTA", "URL engañosa", f"El enlace contiene '@' en la dirección ({u[:60]}), truco clásico de phishing.", 28)
        if IP_HOST_RE.match(host):
            alertas_u.append("usa dirección IP en lugar de dominio")
            sumar("ALTA", "IP directa", f"El enlace apunta directo a una IP ({host}) en vez de un dominio oficial.", 25)
        if host in ACORTADORES:
            alertas_u.append("acortador oculta destino real")
            sumar("MEDIA", "Acortador URL", f"Usa acortador ({host}) que oculta el destino real del enlace.", 15)
        if "xn--" in host:
            alertas_u.append("dominio Punycode (homógrafo)")
            sumar("ALTA", "Dominio homógrafo", f"El enlace usa Punycode ({host}) para imitar otro dominio.", 30)
        if any(host.endswith(tld) for tld in TLDS_RIESGO):
            alertas_u.append("TLD de alto abuso")
            sumar("MEDIA", "Dominio sospechoso", f"El dominio ({host}) usa una extensión muy frecuente en campañas de phishing.", 14)
        urls_analizadas.append({"url": u[:140], "host": host, "alertas": alertas_u})

    # 3. Señales de ingeniería social y urgencia
    for patron, desc, pts in PATRONES_URGENCIA:
        if patron.search(texto_analisis):
            sumar("MEDIA", "Ingeniería social", desc, pts)

    # 4. Adjuntos peligrosos mencionados
    adjuntos = list(dict.fromkeys(ADJUNTOS_PELIGROSOS.findall(texto_analisis)))
    if adjuntos:
        sumar("ALTA", "Adjunto peligroso",
              f"Se mencionan archivos de alto riesgo ({', '.join(adjuntos[:5])}). No los abras.", 25)

    puntaje_riesgo = min(100, riesgo)
    if puntaje_riesgo >= 50:
        veredicto = "ALTO_RIESGO"
        resumen = "Alto riesgo de phishing o suplantación. No hagas clic en enlaces, no descargues adjuntos ni respondas."
        pasos = [
            "No toques ningún enlace ni abras archivos adjuntos de este mensaje.",
            "Si dice ser de tu banco, empresa o proveedor, verificalo entrando a la app oficial o llamando a un teléfono conocido.",
            "Reportalo como phishing/spam en tu proveedor de correo y borralo.",
        ]
    elif puntaje_riesgo >= 20:
        veredicto = "SOSPECHOSO"
        resumen = "El correo presenta señales sospechosas. Verificá al remitente por otro canal antes de actuar."
        pasos = [
            "Confirmá el pedido por un canal independiente (llamada o web oficial, nunca respondiendo este correo).",
            "Revisá el dominio exacto de cada enlace antes de abrirlo.",
        ]
    else:
        veredicto = "BAJO_RIESGO"
        resumen = "No detectamos señales claras de phishing en el texto o cabeceras provistas."
        pasos = [
            "Aun con riesgo bajo, nunca compartas contraseñas ni códigos de 6 dígitos por correo.",
            "Si tenés dudas y pegaste solo el texto, probá pegar las cabeceras completas («Mostrar original» / .eml) para verificar SPF, DKIM y DMARC.",
        ]

    return {
        "veredicto": veredicto,
        "puntaje_riesgo": puntaje_riesgo,
        "resumen": resumen,
        "autenticacion": auth_info,
        "senales": senales,
        "enlaces": urls_analizadas,
        "que_hacer": pasos,
        "fuente": "Criterios RFC 7208/7489 (SPF/DKIM/DMARC), INCIBE y OWASP Anti-Phishing. Análisis 100 % en memoria.",
    }
