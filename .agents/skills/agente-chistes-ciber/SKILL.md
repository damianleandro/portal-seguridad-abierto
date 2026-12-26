---
name: agente-chistes-ciber
description: Agente dedicado a redactar, curar y renovar periódicamente los chistes de ciberseguridad del portal (app/chistes.py y SQLite) manteniendo tono inteligente, educativo y sin alarmismo.
---

# Skill: Agente Renovador de Humor Ciber (`agente-chistes-ciber`)

## Propósito
Mantener vivo y fresco el apartado de humor en ciberseguridad del portal (**Pausa ciber** en portada y `/chistes`) con chistes breves, originales y educativos en español.

## Reglas editoriales obligatorias
1. **Tono inteligente y cercano:** humor blanco sobre hábitos cotidianos (contraseñas, 2FA, phishing, QR, backups, routers, actualizaciones, `.env` en Git).
2. **Sin ofensas ni burlas a víctimas:** nunca bromear con tragedias ni con víctimas reales de ransomware o brechas.
3. **Máximo 2–3 líneas:** pensado para leerse en 5 segundos tanto en celular como en escritorio.
4. **Sin duplicados:** revisar `app/chistes.py` antes de agregar nuevos chistes.

## Procedimiento de renovación
1. Leer `app/chistes.py` (`CHISTES_BASE`).
2. Redactar 2–3 chistes nuevos originales relacionados con buenas prácticas o situaciones reales de la semana.
3. Agregarlos a `CHISTES_BASE` en `app/chistes.py` y ejecutar:
   ```bash
   .venv/bin/python -m scripts.renovar_chistes
   .venv/bin/python -m pytest tests -q
   ```
4. Hacer commit limpio en GitHub (`chore(chistes): renovar humor ciber`) y redesplegar en Cloud Run cuando corresponda.
