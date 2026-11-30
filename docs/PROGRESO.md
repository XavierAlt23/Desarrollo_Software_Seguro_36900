# Bitácora de Progreso y Trazabilidad — VulnMiner

## Estado Actual
- **Última fase completada**: **Fase 4: Model (SEMMA)** — diez experimentos existentes, notebook ejecutado, guía visual completada y artefactos comparativos conservados.
- **Control de versiones**: Último commit `9544595` en `master` (Fases 0–3).
- **Siguiente fase recomendada**: **Fase 5: Assess**. No iniciada; el conjunto `test` permanece reservado.
- **Fases pendientes**: 5 (Assess), 6 (CLI completa).
- **Última actualización**: 2026-11-30 — cierre documentado de Fase 4: Model.

---

## 1. Resumen de Fases Completadas

### Fase 0B (Entorno y Estructura Base) y Fase 1: Sample — APROBADAS
- Entorno `.venv` Python `3.12.10` con versiones exactas en `requirements.txt` y CLI instalable editable `vulnminer`.
- Dataset auditado `data/processed/dataset_v1.csv`: **724** registros (`393` vulnerables / `331` no vulnerables), **278** familias disjuntas (`Union-Find`, `Jaccard < 0.55` entre splits), `0` fugas léxicas y particiones `train` (`498`), `val` (`112`), `test` (`114`).

### Fase 3: Modify (SEMMA) — COMPLETADA Y VERIFICADA
- **Corrección aplicada**: `dynamic_query_concat` en `src/vulnminer/features/static_extractor.py` actualizado para detectar f-strings y concatenaciones SQL en líneas separadas, con pruebas positivas y negativas en `tests/test_modify_pipeline.py`.
- **Pipeline ejecutado**: `scripts/run_modify_pipeline.py` regenerado el 2026-11-30 (`generated_at_utc`: `2026-11-30T16:57:01.973385+00:00`), consistente con el extractor actualizado.
- **Matrices generadas** en `data/processed/features/`: `X_train` (498×3026), `X_val` (112×3026), `X_test` (114×3026), `y_*` con 12 clases OWASP + binario.
- **Artefactos `.joblib`** en `artifacts/`: `feature_pipeline.joblib` (124 KB) + `label_binarizer.joblib`.
- **Features**: 3026 total = 3000 TF-IDF (837 unigramas + 2163 bigramas) + 26 estáticas escaladas.
- **Desbalance**: ratio 4.35x a 40.5x — `class_weight='balanced'` justificado.
- **Pruebas**: `23/23` PASSED (`pytest tests/ -v`).
- **Notebook y Documentación**: `notebooks/03_modify.ipynb` ejecutado limpiamente (`11/11` celdas), 3 gráficos exportados en `docs/figuras/modify/` y guía `docs/aprendizaje/03_Modify.md` completada.
- **Limpieza y Git**: Scripts temporales eliminados y primer commit local realizado.

### Fase 2: Explore (SEMMA) — COMPLETADA Y VERIFICADA
- **Notebook ejecutado**: `notebooks/02_explore.ipynb` orientado exclusivamente sobre `train.csv` (`498` filas x `21` columnas) para evitar *data leakage* indirecto, consultando `val.csv`/`test.csv` solo por metadatos de trazabilidad para confirmar 0 solapamiento.
- **Calidad de `train.csv`**: `0` `NaN`, `0` códigos vacíos, `0` duplicados exactos, `0` inconsistencias entre `is_vulnerable`, `cwe_id` y etiquetas OWASP.
- **Equilibrio binario vs. desbalance por categoría**:
  - Binario en `train`: `262` vulnerables (`52.6%`) vs. `236` no vulnerables (`47.4%`).
  - Lenguajes en `train`: `python` `246` (`129`/`117`), `java` `212` (`108`/`104`), `config` `40` (`25`/`15`).
  - **Desbalance entre las 12 categorías OWASP**: `IR = 7.75x` (`A05:2025` = `93` vs. `API7:2023` = `12`; media = `26.33`).
  - **Coexistencia multietiqueta**: `54` registros en `train.csv` pertenecen simultáneamente a `OWASP Top 10:2025` y `OWASP API 2023`.
- **Longitud de fragmentos (`train.csv`)**:
  - `line_count`: media `35.54`, mediana `34.00`, desv. estándar `25.40`, rango `[2, 124]`, `11` outliers IQR.
  - `char_count`: media `1156.07`, mediana `794.00`, desv. estándar `1075.90`, rango `[48, 5203]`, `25` outliers IQR.
- **Artefactos exportados para Informe Técnico**:
  - `docs/figuras/explore/01_distribucion_categorias_owasp.png`
  - `docs/figuras/explore/02_vulnerables_vs_no_vulnerables.png`
  - `docs/figuras/explore/03_registros_por_lenguaje.png`
  - `docs/figuras/explore/04_frecuencia_patrones_sintacticos.png`
  - `docs/figuras/explore/05_desbalance_entre_clases.png`
  - `docs/figuras/explore/explore_summary.json`
  - `docs/EXPLORE_CONCLUSIONES.md`

### Comandos ejecutados en Fase 2 (Explore)
```powershell
.\.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace notebooks/02_explore.ipynb
.\.venv\Scripts\pytest -v
```

### Fase 4: Model (SEMMA) — COMPLETADA CON LIMITACIÓN PREDICTIVA DOCUMENTADA
- **Reutilización de experimentos**: no se reentrenó. `artifacts/model_metrics_val.json` y `data/processed/features/model_comparison_val.csv` conservan diez candidatos (Regresión Logística y Random Forest OvR) evaluados en `val`.
- **Selección**: `logreg_balanced_C5.0`, según máximo `f1_macro_opt` de validación (desempate por `f1_micro_opt` y menor `hamming_loss_opt`); hiperparámetros `C=5.0`, `class_weight=balanced`, `max_iter=2000`.
- **Métricas reales en `val` con umbrales optimizados**: precision macro `0.8028`, recall macro `0.7887`, F1 macro `0.7702`; precision micro `0.7763`, recall micro `0.7564`, F1 micro `0.7662`; Hamming loss `0.0268`. Con umbral fijo 0.50: F1 macro `0.6456`.
- **Integridad de datos**: el entrenamiento y selección respetan `train`/`val`; no se cargó ni evaluó `test` en notebook ni en el diagnóstico.
- **Notebook**: `notebooks/04_model.ipynb` ejecutado sin errores, con salidas guardadas; contiene tabla comparativa de los 10 experimentos, métricas por clase, selección e inferencia serializada. Exporta `docs/figuras/model/01_comparacion_experimentos_val.png` y `02_f1_por_categoria_val.png`.
- **Inferencia del caso de prueba**: `model.joblib` y `feature_pipeline.joblib` cargan y transforman correctamente. Para el fragmento SQL/f-string, probabilidad A05 `0.0638` queda por debajo del umbral serializado `0.75`, así que no se emite A05. Es una limitación predictiva respecto de la expectativa de la prueba, no un fallo de integración; la prueba y el umbral permanecen intactos.
- **Pruebas completas**: `.\.venv\Scripts\pytest.exe -v` — `25 passed, 1 failed` de `26`. El único fallo es `tests/test_model_training.py::test_serialized_model_artifacts_load_and_infer_for_cli`, que exige que ese ejemplo prediga A05.
- **Cumplimiento de rúbrica Model (PDF, sección 7.4)**: comparar y entrenar dos algoritmos, ajustar mediante validación, comparar métricas, asignar categorías OWASP, justificar la selección y serializar modelo/pipeline. Evidencia: módulo de entrenamiento, artefactos, notebook ejecutado y esta documentación. La condición 10.1.3 (comparar al menos dos algoritmos y justificar el modelo final) queda cubierta.
- **Alcance**: Fase 4 cerrada; detener el trabajo aquí. Evaluación de test y proyectos no vistos corresponde a Assess.

---

## 2. Matriz de Trazabilidad Viva

| Req / Condición | Estado | Módulos / Artefactos Reales | Pruebas (`pytest`) | Evidencia Verificada |
| :--- | :---: | :--- | :--- | :--- |
| **RF01 / CA02** | **Aprobado** | `scripts/build_sample_dataset.py`, `scripts/audit_sample_dataset.py`, `src/vulnminer/data/controlled_cases.py`, `src/vulnminer/ml/splitting.py`, `data/processed/dataset_v1.csv`, `docs/DICCIONARIO_DATOS.md` | `tests/test_sample_dataset.py` (7 tests PASSED) | 724 registros, 278 familias disjuntas (`Jaccard < 0.55`), 0 fugas léxicas |
| **RF02 / CA01** | **En progreso (4/5)** | `notebooks/01_sample.ipynb`–`04_model.ipynb`, `docs/figuras/`, `docs/EXPLORE_CONCLUSIONES.md`, `docs/aprendizaje/01_Sample.md`–`04_Model.md` | Pruebas por fase; notebook Model ejecutado sin errores | Sample, Explore, Modify y Model documentados; Assess permanece pendiente |
| **RF03 / CA03** | **Implementado y documentado (Model)** | `src/vulnminer/ml/training.py`, `scripts/run_model_training.py`, `notebooks/04_model.ipynb`, `artifacts/model.joblib`, `artifacts/model_metadata.json`, `artifacts/model_metrics_val.json` | `tests/test_model_training.py` (2 tests PASSED; 1 integración con expectativa predictiva fallida) | Diez experimentos de Regresión Logística y Random Forest OvR; selección en `val`: F1 macro optimizado `0.7702`; modelo/pipeline serializados; notebook ejecutado sin errores |
| **RF04** | **Implementado y verificado (Modify)** | `src/vulnminer/features/` (`code_tokenizer.py`, `static_extractor.py`, `dataset_cleaner.py`, `label_encoder.py`, `pipeline_builder.py`) | `tests/test_modify_pipeline.py` (7 tests PASSED) | 26 señales estáticas + 3000 TF-IDF = 3026 features; `fit()` exclusivo en `train` |
| **RF05 / CA08** | **Catálogo y Sample/Explore listos** | `src/vulnminer/catalog/owasp_catalog.py` (Representada vs Evaluada vs No evaluada) | `tests/test_fase0b_base.py`, `tests/test_sample_dataset.py` | 12 categorías representadas (`7` OWASP 2025 + `5` API 2023), 8 `No evaluada` |
| **RF06 / CA06** | Pendiente (Fase 6) | `src/vulnminer/discovery/` | Por implementar | — |
| **RF07 / CA04 / CA05** | **Base lista** | `pyproject.toml`, `requirements.txt` (versiones `==`), `src/vulnminer/cli/main.py` | `tests/test_fase0b_base.py` (6 tests PASSED) | Dependencias fijadas + `vulnminer --help` |
| **RF08 / CA07** | **Contrato listo** | `src/vulnminer/domain/models.py` (`Finding` con 13 campos) | `tests/test_fase0b_base.py` | Serialización verificada |
| **RF09 / CA09** | Pendiente (Fase 6) | `src/vulnminer/reporting/` | Por implementar | — |
| **RF10 / CA10** | Pendiente (Fase 5/7) | `src/vulnminer/ml/evaluation.py`, `notebooks/05_assess.ipynb` | Por implementar | — |

---

## 3. Pendientes
- [x] **Ejecutar** `notebooks/03_modify.ipynb` y generar gráficos en `docs/figuras/modify/`.
- [x] **Limpiar** scripts temporales `scripts/_patch_regex.py` y `scripts/_test_regex.py` y verificar `.gitignore` antes del commit.
- [x] **Primer commit Git** — respaldar todo el trabajo verificado de Fases 0–3.
- [x] **Fase 4: Model** — notebook ejecutado, guía visual y trazabilidad actualizadas; 25/26 pruebas pasan. La expectativa de predicción A05 del caso SQL/f-string no coincide con la probabilidad/umbral del modelo y se documentó sin alterar test ni umbrales.
- [ ] **Fase 5: Assess** — Implementar `src/vulnminer/ml/evaluation.py`, `notebooks/05_assess.ipynb`.
- [ ] **Fase 6: CLI completa** — Implementar `src/vulnminer/discovery/`, `src/vulnminer/reporting/`, reporte HTML/JSON.
