# KunturChat – Backend V1 (AUTH + STEGO)

Proyecto Integrador del Primer Parcial. Dos microservicios independientes:

- `auth-service/` – AUTH: usuarios, roles, `user_roles` (N:M), JWT RS256 y RBAC. Ver su README.
- `stego-service/` – STEGO: detección de esteganografía LSB en PNG/BMP. Ver su README.

Documentación y evidencias en `docs/`; scripts en `scripts/`; enunciado en `Proyecto_Integrador_Primer_Parcial.pdf`.

## Puesta en marcha

```bash
cp .env.example .env                              # editar valores
(cd auth-service && npm ci && npm run keys:generate)   # una sola vez (JWT)
./scripts/generate-certs.sh                       # una sola vez (TLS AUTH<->STEGO)
docker compose up -d --build
docker compose --profile seed run --rm auth-seed  # cuentas de demostración
./scripts/verificar-escenarios.sh                 # pruebas T01-T12
```

AUTH: http://localhost:3001 · STEGO: http://localhost:8000

Cada servicio se controla por separado: `docker compose stop stego`, `docker compose up -d auth auth-db`.
