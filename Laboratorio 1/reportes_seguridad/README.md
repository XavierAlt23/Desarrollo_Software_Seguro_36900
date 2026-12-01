# Reportes de seguridad (Entregable 9.6)

Resultados exportados por `vulnminer scan` con el modelo serializado `logreg_balanced_C5.0`
(sin reentrenamiento), generados el 2026-12-01. Cada carpeta contiene `analisis.json`,
`analisis.html` (abrir en el navegador) y `consola.txt` (salida de consola).

| Carpeta | Proyecto analizado | Microservicios | Archivos | Hallazgos potenciales | Confirmados |
|---|---|---:|---:|---:|---:|
| `vulnerable/` | `examples/microservicios_demo/vulnerable` (auth-service, order-service, infraestructura) | 3 | 7 | 7 | 0 |
| `safe/` | `examples/microservicios_demo/safe` (user-service benigno) | 1 | 2 | 1 (falso positivo) | 0 |
| `limit/` | `examples/microservicios_demo/limit` (SQL con f-string) | 1 | 1 | 1 (no detecta A05) | 0 |
| `vampi/` | `data/raw/repos/VAmPI` (API vulnerable pública) | 6 | 13 (+3 omitidos) | 26 | 0 |

Notas:

- Los hallazgos son predicciones probabilísticas que requieren verificación técnica; la CLI no
  confirma vulnerabilidades de forma automática.
- VAmPI también aportó unidades al dataset de entrenamiento, por lo que su reporte ilustra el
  formato de salida y la clasificación por microservicio, no la capacidad de generalización.
- `safe/` y `limit/` documentan un falso positivo y un falso negativo observados; no se ajustaron
  umbrales para ocultarlos.

Regenerar cualquier reporte desde la raíz del repositorio:

```powershell
.\scripts\demo.ps1 -Target .\examples\microservicios_demo\vulnerable -Output .\reportes_seguridad\vulnerable
```
