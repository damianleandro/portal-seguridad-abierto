# Fuentes y condiciones de monitoreo (editable)

## 1. Fuentes primarias recomendadas
| Categoría | Fuente / Repositorio | Frecuencia sugerida | Uso en el portal |
| :--- | :--- | :--- | :--- |
| Vulnerabilidades y KEV | `vulnerability-lookup` (CISA KEV, ENISA, EPSS, VEX) | Cada 4–6 h | Feed principal de brechas activas |
| Contexto de campañas | `OpenCTI` (STIX 2.1) | Diaria | Relación con actores/técnicas MITRE |
| Ecosistemas de software | `OSV.dev` / `osv-scanner` | Diaria | Alertas en paquetes npm, PyPI, Go, Docker |
| Plantillas web/API | `projectdiscovery/nuclei-templates` | Diaria | Detección de CVEs recientes en activos propios |
| Avisos oficiales | Bulletins de navegadores, SO, CERT regionales y fabricantes | Diaria | Confirmación primaria y parches exactos |

## 2. Reglas de priorización (Matriz de impacto cotidiano)
- **Nivel 1 — `ACTUAR HOY` (Rojo):**
  - Explotación activa confirmada (`KEV = true`) en software/dispositivo masivo (navegador, SO, móvil, router, app muy usada) o filtración masiva de credenciales con impacto local.
  - Acción: Alerta destacada en portada + pasos de mitigación en menos de 2 minutos.
- **Nivel 2 — `ACTUALIZAR PRONTO` (Amarillo):**
  - Vulnerabilidad grave (`CVSS ≥ 7.0` o `EPSS` alto) con parche ya disponible, aunque sin explotación masiva confirmada todavía.
  - Acción: Incluir en el resumen diario/semanal con versión mínima segura.
- **Nivel 3 — `INFORMATIVO` (Azul):**
  - Nuevas modalidades de estafa (phishing, QR, deepfakes de voz), cambios de privacidad o vulnerabilidades en entornos técnicos de nicho con lecciones útiles.
  - Acción: Guía preventiva en la sección de educación digital.

## 3. Reglas de verificación contra falsas alarmas
1. Ninguna noticia de redes sociales sube al portal sin confirmación de al menos **una fuente primaria** (aviso oficial, CVE, CERT o medio técnico reconocido con evidencia).
2. Diferenciar siempre entre **brecha confirmada**, **vulnerabilidad parcheada** y **reporte en investigación**.
3. Registrar fecha de publicación y fecha de corrección/parche para mantener el histórico como referencia confiable.
