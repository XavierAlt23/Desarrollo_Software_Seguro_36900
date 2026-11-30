# Bitácora de Progreso y Trazabilidad — VulnMiner

## Estado Actual
- **Última fase completada y verificada**: **Fase 3: Modify (SEMMA)** — Extractor `dynamic_query_concat` corregido, artefactos regenerados, `notebooks/03_modify.ipynb` ejecutado (`11/11` celdas + `3` gráficos en `docs/figuras/modify/`), `docs/aprendizaje/03_Modify.md` completado y `23/23` pruebas pasando en `pytest`.
- **Control de versiones**: Primer commit local realizado en `master` respaldando Fases 0–3.
- **Siguiente fase recomendada**: **Fase 4: Model** (esperando autorización del estudiante).
- **Fases pendientes**: 4 (Model), 5 (Assess), 6 (CLI completa).
- **Última actualización**: 2026-11-30 — Cierre completo de Fase 3: Modify.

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

---

## 2. Matriz de Trazabilidad Viva

| Req / Condición | Estado | Módulos / Artefactos Reales | Pruebas (`pytest`) | Evidencia Verificada |
| :--- | :---: | :--- | :--- | :--- |
| **RF01 / CA02** | **Aprobado** | `scripts/build_sample_dataset.py`, `scripts/audit_sample_dataset.py`, `src/vulnminer/data/controlled_cases.py`, `src/vulnminer/ml/splitting.py`, `data/processed/dataset_v1.csv`, `docs/DICCIONARIO_DATOS.md` | `tests/test_sample_dataset.py` (7 tests PASSED) | 724 registros, 278 familias disjuntas (`Jaccard < 0.55`), 0 fugas léxicas |
| **RF02 / CA01** | **En progreso (2/5)** | `notebooks/01_sample.ipynb`, `notebooks/02_explore.ipynb`, `docs/figuras/explore/*.png`, `docs/EXPLORE_CONCLUSIONES.md`, `docs/aprendizaje/01_Sample.md`, `02_Explore.md` | `tests/test_sample_dataset.py`, `tests/test_explore_artifacts.py` (3 tests PASSED) | Sample aprobado; Explore ejecutado con los 5 gráficos mínimos y 10 análisis |
| **RF03 / CA03** | Pendiente (Fase 4) | `src/vulnminer/ml/training.py`, `notebooks/04_model.ipynb` | Por implementar | — |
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
- [ ] **Fase 4: Model** — Implementar `src/vulnminer/ml/training.py`, `notebooks/04_model.ipynb`.
- [ ] **Fase 5: Assess** — Implementar `src/vulnminer/ml/evaluation.py`, `notebooks/05_assess.ipynb`.
- [ ] **Fase 6: CLI completa** — Implementar `src/vulnminer/discovery/`, `src/vulnminer/reporting/`, reporte HTML/JSON.
