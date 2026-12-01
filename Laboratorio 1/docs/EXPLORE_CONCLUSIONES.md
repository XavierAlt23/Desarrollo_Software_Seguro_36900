# Conclusiones - Explore (PDF 7.2)

## Resultados reproducibles sobre train.csv
- 498 registros x 21 columnas; 262 vulnerables y 236 controles.
- Calidad: {'nulos_reales_nan': 0, 'codigos_vacios': 0, 'duplicados_exactos_code_hash': 0, 'inconsistencia_seguro_con_owasp': 0, 'inconsistencia_vuln_sin_owasp': 0, 'inconsistencia_seguro_con_cwe': 0, 'inconsistencia_vuln_sin_cwe': 0}; sin valores NaN/código vacío, duplicados exactos ni contradicciones detectadas.
- Categorías: 12 representadas; IR 7.75x (93 frente a 12); ambos estándares coexisten en 54 registros.
- Fuentes train: OWASP BenchmarkJava v1.2: 174, OWASP BenchmarkPython v0.1: 193, VulnMiner Controlled Microservice Cases: 120, erev0s/VAmPI: 11; benchmarks = 73.7% del conjunto.
- Líneas: media 35.54, mediana 34.0; caracteres: media 1156.07, mediana 794.0.
- Patrones sintácticos descriptivos se observan en ambas clases; no son reglas de clasificación.

## Representatividad y límites
- Python, Java y configuración tienen positivos y controles; configuración es el grupo menor.
- Las fuentes incluyen benchmarks y casos controlados. La mezcla de fuentes/familias limita la generalización a proyectos y tecnologías no observados.
- Se representan 12 de 20 categorías oficiales; 8 siguen `No evaluada`. El EDA no mide rendimiento del clasificador.
- No se ajustó el modelo ni se usaron etiquetas de val/test.

## Independencia
Hashes, orígenes y familias no se solapan entre pares de train/val/test según la verificación incluida en el notebook.

## Figuras exportadas (300 DPI)
- 01_distribucion_categorias_owasp.png
- 02_vulnerables_vs_no_vulnerables.png
- 03_registros_por_lenguaje.png
- 04_frecuencia_patrones_sintacticos.png
- 05_desbalance_entre_clases.png
- 06_histograma_lineas.png
- 07_histograma_caracteres.png
