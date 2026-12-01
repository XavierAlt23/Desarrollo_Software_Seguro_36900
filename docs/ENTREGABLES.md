# Índice de entregables — VulnMiner

Correspondencia entre la sección 9 del enunciado (`Modelo_mineria_datos (1).pdf`) y los archivos del
repositorio. Estado verificado el 2026-12-01.

| # | Entregable | Ubicación | Verificación |
|---|---|---|---|
| 1 | Repositorio Git del proyecto | Raíz del repositorio: `src/vulnminer/`, `scripts/`, `tests/`, `requirements.txt`, `pyproject.toml`, `README.md` (instalación) | `git log`; instalación con `pip install -r requirements.txt` y `pip install -e .` |
| 2 | Dataset etiquetado | `data/processed/dataset_v1.csv` (724 registros: 393 vulnerables, 331 controles), `train.csv`/`val.csv`/`test.csv` (498/112/114), `sources_manifest.json` (fuentes), `cwe_owasp_mapping.csv` (CWE–OWASP), `docs/DICCIONARIO_DATOS.md` | `pytest tests/test_sample_dataset.py` |
| 3 | Notebooks SEMMA | `notebooks/01_sample.ipynb`, `02_explore.ipynb`, `03_modify.ipynb`, `04_model.ipynb`, `05_assess.ipynb`; figuras en `docs/figuras/<fase>/` | Notebooks ejecutados con salidas guardadas |
| 4 | Modelo entrenado y serializado | `artifacts/model.joblib`, `artifacts/feature_pipeline.joblib`, `artifacts/label_binarizer.joblib`, `artifacts/model_metadata.json` (umbrales), `artifacts/model_metrics_val.json`, `artifacts/model_metrics_test.json` | Modelo `logreg_balanced_C5.0`; F1 macro val 0.7702, test 0.6710 |
| 5 | Herramienta CLI funcional | `src/vulnminer/cli/main.py`; comando `vulnminer scan <target> --standards owasp2025,api2023 --format json,html --output <dir>` | `pytest tests/test_cli_integration.py` (3 passed) |
| 6 | Reportes de seguridad | `reportes_seguridad/{vulnerable,safe,limit,vampi}/analisis.json` y `analisis.html`; resumen en `reportes_seguridad/README.md` | Generados con la CLI y el modelo serializado, sin reentrenar |
| 7 | Informe técnico | `docs/INFORME_TECNICO.md` (fuente) y `VulnMiner_Informe_Tecnico.pdf` (versión entregable, fuera del repositorio) | Problema, metodología, arquitectura, experimentos, resultados, limitaciones y conclusiones |
| 8 | Demostración funcional | `scripts/demo.ps1`, `docs/GUIA_DEMOSTRACION.md`, proyectos de ejemplo en `examples/microservicios_demo/` | Ejecutar `.\scripts\demo.ps1 -Target <proyecto-del-docente>` el día de la defensa |

## Estado de las pruebas

`pytest` completo: `30 passed, 1 failed`. La falla
(`tests/test_model_training.py::test_serialized_model_artifacts_load_and_infer_for_cli`) es una
limitación predictiva documentada: el modelo no etiqueta como A05 un SQL construido con f-string
(probabilidad 0.0638 frente al umbral 0.75). No se modificaron umbrales para ocultarla.

## Pendiente

- Demostración sobre el proyecto de microservicios desconocido del docente: solo puede ejecutarse
  cuando se reciba ese proyecto.
