# VulnMiner

Herramienta CLI inteligente basada en minería de datos y aprendizaje supervisado (metodología **SEMMA**) para la clasificación de posibles vulnerabilidades en arquitecturas de microservicios conforme a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

> Proyecto académico — Universidad de las Fuerzas Armadas ESPE — Desarrollo de Software Seguro (Laboratorio 1).

## Alcance y Advertencia Metodológica

- **Lenguajes y configuraciones soportadas**: Python (`.py`), Java (`.java`) y archivos de configuración/dependencias/API (`application.yml`, `application.properties`, `Dockerfile`, `docker-compose.yml`, `pom.xml`, `requirements.txt`, `openapi.*`, `swagger.*`).
- **Hallazgos potenciales vs. vulnerabilidades confirmadas**: Las predicciones del modelo (`LogisticRegression OvR`) representan **hallazgos potenciales** (`Requiere verificacion` o `Pendiente de revision`), no vulnerabilidades confirmadas automáticamente.
- **Sin garantía de seguridad**: La ausencia de hallazgos **no** garantiza que un proyecto sea seguro (el modelo tiene limitaciones de generalización y 8 de las 20 categorías OWASP están declaradas explícitamente como `No evaluada` en v1).

## Instalación en entorno local (Windows PowerShell, Python 3.12)

```powershell
cd C:\ruta\al\repositorio\VulnMiner
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
```

## Ejecución de la CLI

Desde la raíz del repositorio, reemplaza la ruta de ejemplo por la del proyecto objetivo:

```powershell
.\.venv\Scripts\vulnminer.exe scan C:\ruta\a\proyecto-microservicios `
  --standards owasp2025,api2023 `
  --format json,html `
  --output C:\ruta\a\proyecto-microservicios\reportes
```

Alternativamente, activa el entorno virtual desde la carpeta del repositorio:

```powershell
.\.venv\Scripts\Activate.ps1
vulnminer scan C:\ruta\a\proyecto-microservicios `
  --standards owasp2025,api2023 `
  --format json,html `
  --output C:\ruta\a\proyecto-microservicios\reportes
```

La CLI genera `analisis.json` y `analisis.html` en la carpeta indicada. Sus predicciones
son hallazgos potenciales que requieren revisión; un reporte sin hallazgos no certifica
que el proyecto sea seguro. La categoría o la severidad tampoco quedan confirmadas por el modelo.

### Opciones del comando `scan`

| Argumento | Descripción | Valor por defecto |
| :--- | :--- | :--- |
| `target` | Directorio raíz del proyecto de microservicios | *(obligatorio)* |
| `--standards` | Estándares a reportar (`owasp2025`, `api2023`) | `owasp2025,api2023` |
| `--format` | Formatos de salida (`json`, `html`) | `json,html` |
| `--output` | Carpeta de destino para `analisis.json` y `analisis.html` | `./reportes` |
| `--artifacts-dir` | Carpeta con modelo, pipeline y `model_metadata.json` | `artifacts/` del proyecto |

## Verificación y pruebas automatizadas

```powershell
.\.venv\Scripts\vulnminer.exe --help
.\.venv\Scripts\pytest.exe tests/test_cli_integration.py -v
.\.venv\Scripts\pytest.exe -v
```

### Demostración reproducible

Desde la raíz del repositorio:

```powershell
.\.venv\Scripts\pytest.exe tests/test_cli_integration.py -v
.\.venv\Scripts\vulnminer.exe --help
```

La suite E2E construye sus proyectos temporales y verifica escenarios vulnerables,
benignos e inválidos; no depende de una fixture versionada. Para analizar un proyecto,
usa el comando `scan` anterior con la ruta correspondiente como `target`.

Para la demostración con un proyecto desconocido (por ejemplo, el proporcionado por el docente):

```powershell
.\scripts\demo.ps1 -Target C:\ruta\al\proyecto
```

El script guarda `analisis.json`, `analisis.html` y `consola.txt` en
`reportes_seguridad\<nombre-del-proyecto>\` y abre el reporte HTML. Los reportes ya generados
están descritos en `reportes_seguridad/README.md`, y el índice de entregables en
`docs/ENTREGABLES.md`.
