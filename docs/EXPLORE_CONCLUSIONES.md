# Conclusiones de la Fase 2 (SEMMA — Explore) para el Informe Técnico

## 1. Calidad e Integridad del Conjunto de Entrenamiento (`train.csv`)
- **Volumen analizado**: `498` registros x `21` columnas (respetando aislamiento estricto de `val.csv` y `test.csv`).
- **Calidad verificada**: `0` valores `NaN`, `0` códigos vacíos, `0` duplicados exactos y `0` inconsistencias entre `is_vulnerable`, `cwe_id` y etiquetas OWASP.
- **Independencia entre particiones**: `0` solapamientos de `code_hash`, `origin_unit` y `source_group` entre `train`, `val` y `test`.

## 2. Hallazgos Clave que Guían las Fases *Modify* y *Model*
1. **Equilibrio binario vs. desbalance por categoría**: A nivel binario `train.csv` es equilibrado (`262` vulnerables = `52.6%` vs. `236` seguros = `47.4%`), pero entre las 12 categorías OWASP existe un **Imbalance Ratio de `7.75x`** (`A05:2025` = `93` vs. `API7:2023` = `12`). **Decisión**: aplicar `class_weight='balanced'` y priorizar `F1-macro` y `Recall` por categoría.
2. **Coexistencia multietiqueta confirmada**: `54` registros en `train.csv` (`10.8%`) pertenecen simultáneamente a `OWASP Top 10:2025` y `OWASP API 2023` (`A01+API1`, `A01+API7`, `A07+API2`, `A02+API8`). **Decisión**: emplear `MultiLabelBinarizer` + `OneVsRestClassifier`.
3. **Variabilidad de longitud entre lenguajes**: Media global de `35.54` líneas (mediana `34.0`, desv. estándar `25.4`). **Decisión**: usar normalización `L2` en `TF-IDF` y escalado numérico para características estáticas.
4. **Insuficiencia de reglas estáticas aisladas**: Los patrones sintácticos clave (SQL, REST, JWT, criptografía, HTTP saliente) aparecen tanto en fragmentos vulnerables como en controles seguros. **Decisión**: arquitectura híbrida `FeatureUnion(TF-IDF + StaticFeatureExtractor)` donde el clasificador supervisado aprende el contexto completo.

## 3. Gráficos Exportados (`docs/figuras/explore/`)
- `01_distribucion_categorias_owasp.png`
- `02_vulnerables_vs_no_vulnerables.png`
- `03_registros_por_lenguaje.png`
- `04_frecuencia_patrones_sintacticos.png`
- `05_desbalance_entre_clases.png`
