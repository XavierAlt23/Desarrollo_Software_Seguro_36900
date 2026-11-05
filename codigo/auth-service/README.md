# AUTH – Autenticación y autorización (JWT RS256 + RBAC)

Backend V1 del Proyecto Integrador (Desarrollo de Software Seguro, NRC 36900).
Es la **única autoridad de identidad y roles**: administra `users`, `roles` y
`user_roles` (relación N:M), emite JWT firmados y responde a STEGO si una
operación está permitida **con los roles de este momento**.

## Puesta en marcha

```bash
cp .env.example .env            # editar contraseñas y SERVICE_API_KEY_STEGO
npm install
npm run keys:generate           # crea keys/jwt-private.pem y keys/jwt-public.pem
docker compose up -d            # solo PostgreSQL (puerto del .env)
npm run seed                    # roles y 5 cuentas de demostración (usa SEED_PASSWORD)
npm run start:dev
```

- API: `http://localhost:3001/api/v1` · Swagger: `http://localhost:3001/docs` (no en producción)
- OpenAPI exportado: [`docs/openapi.json`](docs/openapi.json)
- Las tablas se crean con la **migración** `src/database/migrations/` (al iniciar si `DB_MIGRATIONS_RUN=true`).
  El esquema **nunca** se sincroniza automáticamente.

> **Cambio de esquema.** `user_roles` ahora tiene `id` propio, `UNIQUE(user_id, role_id)` y la
> tabla `roles` una columna `descripcion`. Una base creada con la versión anterior (`synchronize`)
> no es compatible: recréela (`docker compose down -v` y vuelva a levantar).

## Roles y matriz de permisos

| Rol | Puede |
|---|---|
| `ADMIN` | Todas las operaciones administrativas (`/users`, `/roles`, `/user-roles`); `steganography.analyze`; `steganography.results.read` (de cualquier usuario) |
| `ANALYST` | `steganography.analyze`; `steganography.results.read` (solo los propios) |
| `USER` | Su perfil (`/auth/profile`) y las operaciones expresamente habilitadas; **no** puede analizar |

Qué rol tiene cada usuario sale **siempre de PostgreSQL**. La matriz rol → acción vive en
[`src/authorization/authorization.policy.ts`](src/authorization/authorization.policy.ts); una acción que
no figure ahí se deniega. Un usuario puede acumular roles; basta uno que conceda la acción.

Cuentas de demostración (`npm run seed`, contraseña = `SEED_PASSWORD`):

| Usuario | Roles |
|---|---|
| `jperez` | ADMIN |
| `mgomez` | ANALYST |
| `cvega` | USER + ANALYST (un usuario con **dos** roles) |
| `amendoza` | ANALYST (ANALYST está asignado a **tres** usuarios) |
| `lcastro` | USER |

## API (prefijo `/api/v1`)

| Método | Ruta | Acceso |
|---|---|---|
| POST | `/auth/login` | Público, 5 intentos/min por IP |
| GET | `/auth/profile` (alias `/auth/me`) | Usuario autenticado |
| POST | `/auth/logout` | Usuario autenticado; invalida **todos** sus JWT anteriores |
| POST, GET | `/users` · GET `/users/:id` · GET `/users/cedula/:cedula` | ADMIN |
| PATCH, DELETE | `/users/:id` | ADMIN (DELETE es lógico) |
| POST, GET | `/roles` · GET `/roles/:id` | ADMIN |
| PATCH, DELETE | `/roles/:id` | ADMIN |
| POST | `/user-roles` | ADMIN; 404 si no existe el usuario/rol, 409 si ya está asignado |
| GET | `/user-roles/user/:userId` | ADMIN (devuelve los `id` de cada asignación) |
| DELETE | `/user-roles/:id` | ADMIN; surte efecto de inmediato |
| GET | `/health` | Público |
| **POST** | **`/internal/authorization/check`** | **Solo STEGO** (`X-Service-Key`); **sin** `/api` ni versión |

Códigos: `401` token ausente/inválido/vencido/revocado · `403` sin permiso · `409` duplicado · `429` límite de tasa.

### Contrato interno con STEGO

```
POST https://auth:3443/internal/authorization/check      (TLS 1.3 + certificado de cliente)
X-Service-Key: <SERVICE_API_KEY_STEGO>
{"subject_token":"<JWT>","action":"steganography.analyze","resource_id":null}

200 {"subject_id":"<uuid>","action":"steganography.analyze","allowed":true,
     "reason":"active_role_grants_permission","roles":["ANALYST"]}
```

AUTH vuelve a validar firma (RS256), emisor, audiencia, vigencia y `tokenVersion`, consulta usuario y
roles en la base de datos y aplica la matriz. `allowed:false` (200) significa «autenticado pero sin
permiso»; `401` significa token inválido, vencido o revocado, o servicio no autenticado.

### Canal seguro entre servicios (TLS 1.3 + mTLS + clave de servicio)

Con `INTERNAL_TLS_PORT` definido (así lo configura el `docker-compose`), AUTH abre un **segundo listener HTTPS**
(`src/internal-tls.ts`) y el endpoint interno **solo responde por él**:

1. **Canal:** TLS 1.3 mínimo y `requestCert + rejectUnauthorized`: un cliente sin certificado firmado por la CA interna
   ni siquiera completa el handshake. El guard exige además que el CN del certificado sea `stego-service`.
2. **Aplicación:** `X-Service-Key`, comparada en tiempo constante.
3. **Red:** el puerto 3443 no se publica en el host; solo es alcanzable desde la red interna del compose.

Por el puerto público (3001) el endpoint responde `401` aunque se tenga la clave. Sin `INTERNAL_TLS_PORT` (desarrollo
local, pruebas) el endpoint responde por HTTP protegido solo con la clave: **no usar así fuera de desarrollo**.
Los certificados se generan con `../scripts/generate-certs.sh` (CA propia, 365 días).

## Cómo se cumple lo que pide el enunciado

| Requisito | Implementación |
|---|---|
| Contraseñas con Argon2id | `argon2.hash(..., { type: argon2id })`; hash ficticio para igualar tiempos si el usuario no existe |
| JWT firmado, con expiración y `sub` | RS256, `exp` ≤ 900 s por defecto, `iss`/`aud` verificados |
| Clave privada solo en AUTH | Par RSA en archivos (`JWT_PRIVATE_KEY_PATH`); STEGO solo recibe la pública (opcional) |
| Roles no confiables en el JWT | El token lleva `sub`, `username`, `tokenVersion`, `typ`; **no** lleva roles |
| Retirar un rol surte efecto aunque el JWT no haya vencido | Cada petición consulta `user_roles`/`roles`; cubierto por las pruebas T07 |
| Logout efectivo | `tokenVersion` se incrementa y los JWT anteriores dejan de ser válidos |
| Relación N:M real | Tabla `user_roles` con PK `id`, FK a `users` y `roles`, `UNIQUE(user_id, role_id)` |
| Mass assignment | `ValidationPipe` con `whitelist` + `forbidNonWhitelisted`; DTO sin campos de rol |
| Autenticación entre servicios | `X-Service-Key` comparado en tiempo constante (SHA-256 + `timingSafeEqual`) |
| Canal seguro entre servicios | Listener HTTPS interno con TLS 1.3 y certificado de cliente (mTLS); el endpoint no responde por el puerto público |
| OpenAPI completo | `@nestjs/swagger` en controladores y DTO (cuerpos, restricciones, 401/403/409/429); exportado en `docs/openapi.json` |
| Bitácoras sin secretos | Se registran sujeto, acción y resultado; nunca el JWT ni contraseñas |
| Esquema versionado | Migración inicial; `synchronize: false` |

## Pruebas

```bash
npm test            # 44 pruebas unitarias (decisión de autorización, falsificación de JWT, guard de servicio y mTLS, DTO)
npm run test:e2e    # 38 pruebas contra PostgreSQL real (migración, N:M, RBAC, T02–T08, T12)
```

Salidas guardadas en [`../docs/evidencia/`](../docs/evidencia) (`auth_tests_unitarias.txt`, `auth_tests_e2e.txt`).

- Las pruebas e2e usan un **esquema temporal** (`e2e_xxxx`) que crean y eliminan; no tocan `public`.
- Requieren la base del `.env` accesible. `WRITE_OPENAPI=1 npm run test:e2e` regenera `docs/openapi.json`.
- Falsificaciones probadas: firma con otra clave RSA, token vencido, emisor/audiencia erróneos,
  **confusión de algoritmo (HS256 firmado con la clave pública)**, `alg: none`, payload alterado, `typ` distinto.

Cobertura de los escenarios del Anexo D: T02, T03, T04, T05, T06, T07, T08 (con STEGO) y T12.
T01 (arranque independiente) y T08/T09–T11 se demuestran con el stack completo.

## Rotación de claves y certificados

| Secreto | Cuándo | Procedimiento | Efecto |
|---|---|---|---|
| Par RSA del JWT (`keys/`) | Sospecha de filtración o cada 6–12 meses | Mover `keys/` aparte, `npm run keys:generate`, reiniciar **AUTH y STEGO** (STEGO lee la pública montada) | Los JWT firmados con la clave anterior dejan de ser válidos (vida máxima 15 min): los usuarios inician sesión de nuevo |
| Certificados TLS internos (`certs/`) | Antes de 365 días o ante sospecha | Borrar `certs/`, `./scripts/generate-certs.sh`, `docker compose up -d --force-recreate auth stego` | Reconexión inmediata; el certificado viejo deja de aceptarse |
| `SERVICE_API_KEY` | Sospecha de filtración | Cambiar el valor en `.env` y recrear `auth` y `stego` | Hasta recrear, STEGO recibe 401 y falla cerrado (503) |

El JWT no incluye `kid`: una rotación sin interrupción (aceptar dos claves a la vez, JWKS) queda como mejora futura.
Estos procedimientos están documentados pero no se ensayaron en un entorno de producción.

## Límites conocidos

- **Matriz rol → acción en código.** Quién tiene qué rol está en la base de datos, pero qué acciones
  concede cada rol está en `authorization.policy.ts`. Si se exigiera editarla sin desplegar, habría que
  moverla a una tabla `role_permissions`.
- **Sin bloqueo por cuenta.** El login limita por IP (5/min) pero no bloquea una cuenta atacada desde
  muchas IP (riesgo R01). Pendiente: bloqueo progresivo por cuenta.
- **El logout cierra todas las sesiones** del usuario (un solo `tokenVersion`).
- **Sin consulta a la base por decisión** salvo la de usuario+roles; con mucho tráfico convendría una caché
  de TTL muy corto, aceptando ese margen de revocación.
- La imagen Docker se construyó y se ejecutó con el `docker-compose` común (ver el README general).
