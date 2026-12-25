---
name: orquestar-analisis-seguridad
description: Combina resultados de osv-scanner, Gitleaks/TruffleHog, nuclei-templates y revisiones de código sobre activos propios o autorizados y los normaliza para DefectDojo o SQLite.
---

# Skill: Orquestación de análisis de seguridad

## Precondición obligatoria
Confirmar antes de ejecutar cualquier escaneo activo que el dominio, IP o repositorio **pertenece al usuario o cuenta con autorización escrita**.

## Capas de análisis disponibles
1. **Dependencias y contenedores (SCA):** `google/osv-scanner` (preferentemente con base offline para reproducibilidad y velocidad).
2. **Credenciales y secretos filtrados:** `Gitleaks` (rápido para pre-commit/CI con baseline) y `TruffleHog` (para verificar si una credencial sigue activa).
3. **Configuración y CVEs web/API:** Plantillas seleccionadas de `projectdiscovery/nuclei-templates` (evitar escaneos intrusivos o destructivos).
4. **Revisión de lógica y código fuente:** `cloudflare/security-audit-skill` (con validación adversaria para reducir falsos positivos).

## Normalización de salida
- Agrupar todos los hallazgos en un esquema común: `activo`, `herramienta`, `cve_o_regla`, `severidad`, `evidencia_resumida`, `remediacion`, `estado` (`nuevo`, `en_revisión`, `parcheado`, `falso_positivo`).
- Enviar o importar los reportes JSON/SARIF a `DefectDojo` (o tabla local SQLite) para deduplicar hallazgos repetidos.
