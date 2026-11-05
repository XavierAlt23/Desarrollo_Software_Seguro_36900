# STEGO – Microservicio de detección de esteganografía

Backend V1 del Proyecto Integrador (Desarrollo de Software Seguro, NRC 36900).
Recibe imágenes **PNG/BMP**, las valida, ejecuta un análisis estadístico **LSB**
y guarda un registro verificable. Solo trabaja después de que **AUTH** confirme
la identidad y los permisos vigentes del solicitante.

> Un resultado `sospechoso` es un **indicio**, no una prueba de esteganografía.

## Arquitectura y límites de confianza

```
Cliente ──Bearer JWT──▶ STEGO ──POST /internal/authorization/check──▶ AUTH
                          │   (HTTPS TLS 1.3 + mTLS + X-Service-Key)    │
                          │                                             └─ users / roles / user_roles
                          ├─ BD propia de STEGO (tabla analyses)
                          └─ storage/quarantine (archivos retenidos)
```

- STEGO **no** lee la base de datos de AUTH, **no** guarda contraseñas y **no**
  recibe la clave privada de firma.
- STEGO **no** acepta roles ni permisos enviados por el cliente: la decisión
  (`allowed`) y el `subject_id` salen de AUTH.
- Denegación por defecto: si AUTH no responde, responde algo inválido o no hay
  decisión verificable → `503` y el archivo **no se procesa**.
- El cuerpo (el archivo) solo se lee **después** de que AUTH autorizó.

## Endpoints

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| POST | `/api/steganography/analyze` | ADMIN o ANALYST | `multipart/form-data`, campo `file` (PNG/BMP) |
| GET | `/api/steganography/results/{id}` | RBAC vigente + propietario (o ADMIN) | Consulta un resultado |
| GET | `/health` | Público | Estado del servicio |

Códigos: `401` token ausente/inválido/vencido · `403` sin permiso o recurso ajeno ·
`404` análisis inexistente · `411` falta Content-Length · `413` archivo/imagen demasiado grande ·
`415` formato no admitido · `422` imagen corrupta o vacía · `429` límite de solicitudes ·
`503` AUTH no disponible. OpenAPI en `/docs` y `/openapi.json` (desactivar con `ENABLE_DOCS=false`).

### Ejemplo de respuesta (Anexo C del enunciado)

```json
{
  "analysis_id": "5c0e...",
  "user_id": "1111...",
  "filename": "lsb_25.png",
  "sha256": "4b37...",
  "technique": "lsb_rs_analysis+chi_square",
  "status": "sospechoso",
  "indicators": {"anomaly_score": 0.1967, "threshold": 0.12, "threshold_inconclusive": 0.06, "channels": {"...": {}}},
  "action": "cuarentena",
  "limitations": "Resultado indicativo, no concluyente. ...",
  "created_at": "2026-11-04T12:00:00Z"
}
```

`status`: `sin_indicios` · `sospechoso` · `no_concluyente` · `error`.
`action` (política): `ninguna` · `advertencia` (retiene) · `cuarentena` (retiene) · `rechazo`.

`error` se registra cuando el análisis falla por una causa interna **después** de validar el archivo: la política es
`rechazo`, el archivo queda retenido (falla cerrada) y la respuesta no revela detalles internos. Los archivos que no
superan la validación (415/413/422) se rechazan con su código HTTP y se registran en la bitácora, sin guardarse.

**Retención de la cuarentena:** los archivos retenidos se eliminan pasados `QUARANTINE_RETENTION_DAYS` (30 por defecto);
la limpieza corre al iniciar y cada hora. El registro del análisis y su SHA-256 se conservan como evidencia, y solo se
borran rutas que estén dentro del almacén (protección contra *path traversal*).

## Contrato con AUTH (implementado en `auth-service`)

`POST /internal/authorization/check`

**Canal seguro.** Con `AUTH_SERVICE_URL=https://…` STEGO verifica el certificado de AUTH contra la CA interna
(`AUTH_CA_CERT_PATH`, incluyendo el nombre de host), exige **TLS 1.3** y presenta su propio certificado de cliente
(`AUTH_CLIENT_CERT_PATH` / `AUTH_CLIENT_KEY_PATH`, CN=`stego-service`). Con `AUTH_REQUIRE_TLS=true` (así lo configura el
compose) STEGO **se niega a iniciar** si la URL no es `https://` o falta el certificado de cliente. Probado con un
handshake real: acepta con certificado válido; rechaza sin certificado de cliente, con una CA no confiable y por HTTP plano.

```
Cabecera : X-Service-Key: <SERVICE_API_KEY de STEGO>      (comparar en tiempo constante)
Petición : {"subject_token": "<JWT>", "action": "steganography.analyze", "resource_id": null}
Respuesta: {"subject_id": "<uuid>", "action": "steganography.analyze", "allowed": true,
            "reason": "active_role_grants_permission", "roles": ["ANALYST"]}
```

- `401` si el JWT es inválido, vencido o revocado. `403` también es válido para denegar.
- Debe validar de nuevo firma, emisor, audiencia, vigencia y `tokenVersion`, y leer los
  **roles vigentes de la base de datos** (así, retirar un rol surte efecto aunque el JWT no haya vencido).
- Acciones: `steganography.analyze` (ADMIN, ANALYST) y `steganography.results.read`
  (ADMIN, ANALYST; `resource_id` = id del análisis).
- `roles` es necesario para que STEGO permita a ADMIN consultar análisis ajenos.
- Esta ruta no debe ser alcanzable desde fuera de la red interna.

## Análisis esteganográfico

Dos técnicas sobre cada canal de color (solo reemplazo de LSB en imágenes sin pérdida):

1. **RS Analysis** (Fridrich, Goljan y Du, 2001) – estima la fracción de LSB reemplazados.
   Es el indicador que decide: `anomaly_score` = máximo entre canales.
2. **Chi-cuadrado de pares de valores** (Westfeld y Pfitzmann, 1999) – se informa como
   evidencia complementaria (`chi2_p_value`); no decide por sí sola.

Clasificación: `score ≥ 0.12` → `sospechoso` (cuarentena) · `0.06 ≤ score < 0.12` →
`no_concluyente` (advertencia) · menor → `sin_indicios`. Imágenes con menos de 20 000
muestras por canal siempre son `no_concluyente`.

Los umbrales son **metas del piloto**, elegidos con las mediciones de abajo.

### Evaluación del detector (reproducible)

```
python scripts/evaluate_detector.py <fotos...>
```

Resultado con 26 fotografías reales (fondos de Windows) en 2 tamaños = 52 imágenes limpias
(`docs/evaluacion_detector.txt`):

| Carga (fracción de la capacidad LSB) | Detectada como sospechosa | Falso negativo | Ni sospechosa ni dudosa |
|---|---|---|---|
| 5 % | 3,8 % | 96,2 % | 46,2 % |
| 10 % | 25,0 % | 75,0 % | 3,8 % |
| 25 % | 100 % | 0 % | 0 % |
| 50 % | 100 % | 0 % | 0 % |
| 100 % | 100 % | 0 % | 0 % |

- Falso positivo (limpia marcada sospechosa): **0 %**.
- Limpias bloqueadas (sospechosas + no concluyentes): **15,4 %** → **supera** la meta K07 (≤ 10 %).
- Fallo con cargas ≥ 25 %: 0 %. Con cargas pequeñas (≤ 10 %) **no se cumple** la meta K06 (≤ 5 %).

Límites que hay que decir en voz alta:
- Cargas pequeñas (< ~10 % de la capacidad) pasan inadvertidas con estos umbrales.
- Solo detecta reemplazo de LSB. No detecta LSB matching, esteganografía en paleta, en
  metadatos, al final del archivo, ni en dominios de transformada (JPEG).
- Las 52 imágenes salen de solo 26 fotos de una misma fuente: la medición es orientativa,
  no una garantía estadística. Hay que repetirla con imágenes propias del proyecto.
- Imágenes sintéticas muy lisas o ya procesadas pueden dar falsos positivos.
- El antimalware no está incluido: este servicio no ejecuta ni analiza código de los archivos.

## Controles de seguridad implementados

| Control | Dónde |
|---|---|
| Extensión + `Content-Type` + firma real (magic bytes) coherentes | `services/file_validation.py` |
| Tamaño máximo con lectura acotada (413) y `Content-Length` obligatorio | `file_validation.py`, `main.py` |
| Decodificación completa y límite de píxeles (bomba de descompresión) | `file_validation.py` |
| Nombre original solo informativo y saneado; el archivo se guarda con nombre aleatorio sin extensión | `steganography.py` |
| Cuarentena fuera de rutas públicas, permisos 0600; limpias no se conservan (solo SHA-256) | `steganography.py` |
| Autorización vigente por operación (Zero Trust) y fallo seguro | `clients/auth_service.py` |
| Propiedad del recurso (IDOR) | `GET /results/{id}` |
| Bitácora sin tokens ni contenido (`stego.audit`) | `security/dependencies.py` |
| Límite de análisis por usuario (CPU) | `steganography.py` |
| Canal a AUTH con TLS 1.3 + mTLS; no inicia sin TLS si `AUTH_REQUIRE_TLS` | `clients/auth_service.py` |
| Fallo del análisis → estado `error`, rechazo y retención (falla cerrada) | `steganography.py` |
| Retención y limpieza de la cuarentena (con protección contra *path traversal*) | `services/quarantine.py` |
| Rechazo de HS256/`none` en verificación local | `security/token.py` |
| Contenedor sin root, cabeceras `nosniff`/`no-store` | `Dockerfile`, `main.py` |

## Ejecución

**Con Docker (recomendado):** desde la carpeta superior, `docker compose up -d --build`
(ver el [README general](../README.md)). OpenAPI exportado: [`docs/openapi.json`](docs/openapi.json).

**Sin Docker:**

```bash
cp .env.example .env           # editar DATABASE_URL y SERVICE_API_KEY
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Las tablas se crean al iniciar (`create_all`). Para evolucionar el esquema en producción usar migraciones (Alembic).

### Pruebas

```bash
pip install -r requirements-dev.txt
python scripts/make_samples.py <una_foto.jpg> samples    # regenera las muestras
pytest
```

51 pruebas. Simulan AUTH con `httpx.MockTransport` y cubren los escenarios del Anexo D:
T03 (401), T04 (403), T08 (AUTH caído), T09 (limpia vs. LSB), T10 (archivos inválidos),
T11 (análisis ajeno) y T12 (bitácoras sin secretos). Además hay un **handshake TLS 1.3 con certificado de cliente real**
(`tests/test_mtls_and_retention.py`), el estado `error` y la retención de cuarentena.
T01, T02, T05, T06 y T07 dependen de AUTH: se verifican con el stack completo en
[`../docs/evidencia/escenarios_T01-T12.txt`](../docs/evidencia/escenarios_T01-T12.txt).
Salida de esta suite: [`../docs/evidencia/stego_tests.txt`](../docs/evidencia/stego_tests.txt).

### Muestras (`samples/`)

`clean.png`, `clean.bmp` (originales) · `lsb_25.png`, `lsb_50.png`, `lsb_100.png` (LSB
reemplazado) · `lsb_text.png` (mensaje de texto oculto: carga pequeña, **se espera que el
detector no lo marque sospechoso**; sirve para mostrar el límite).
