---
name: monitoreo-brechas-cotidianas
description: Filtra y clasifica noticias de ciberseguridad, CVEs, catálogos KEV y filtraciones de datos priorizando aquellos con impacto real en la vida cotidiana y pymes.
---

# Skill: Monitoreo de brechas con impacto cotidiano

## Condiciones de inclusión (se debe cumplir al menos 1)
1. **Explotación activa confirmada:** Aparece en CISA KEV, ENISA KEV o boletines oficiales de fabricantes/CERT con ataques reales en curso.
2. **Afecta tecnología masiva de uso diario:**
   - Navegadores (Chrome, Safari, Edge, Firefox).
   - Sistemas operativos y celulares (Windows, Android, iOS, macOS, Linux).
   - Mensajería, correo y oficina (WhatsApp, Telegram, Gmail, Outlook, Microsoft 365, Google Workspace).
   - Routers domésticos, cámaras IP, VPNs o apps bancarias/billeteras virtuales.
   - Ecosistemas de software muy usados (Node/npm, Python/PyPI, GitHub Actions, Docker, WordPress, Joomla).
3. **Filtración de datos o estafas regionales/cotidianas:** Brechas confirmadas que expongan correos, contraseñas, DNI o tarjetas, o campañas de phishing/smishing/QR masivas con impacto local (ej. Argentina / LATAM / España).
4. **Severidad y riesgo práctico:** CVSS ≥ 7.0 **y/o** puntaje EPSS elevado cuando no exige privilegios previos ni interacción compleja del usuario.

## Condiciones de exclusión (no publicar como alerta principal)
- Vulnerabilidades puramente teóricas sin PoC ni uso masivo.
- Rumores de foros no verificados por fuentes confiables.
- Incidentes internos de nicho sin impacto para usuarios, desarrolladores o pymes generales.

## Estructura de cada evento registrado
- `id_evento`, `fecha_deteccion`, `fuente_oficial_url`
- `cve_o_referencia` (si aplica)
- `nivel_impacto_cotidiano`: `CRÍTICO` (actuar hoy) | `ALTO` (actualizar esta semana) | `INFORMATIVO` (estar atento)
- `explotacion_activa`: `sí` | `no` | `en_investigación`
- `tecnologias_afectadas`
- `accion_inmediata` (1–2 pasos claros para personas no técnicas)
