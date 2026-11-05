#!/usr/bin/env bash
# Puesta en marcha completa, paso a paso.
#
#   ./scripts/setup.sh          # pausa tras cada paso (Enter para continuar, q para salir)
#   ./scripts/setup.sh --yes    # sin pausas, solo muestra el progreso
#
# Pasos: .env -> llaves JWT -> certificados TLS -> build/up -> seed -> verificación.
# Cada paso es idempotente: si el artefacto ya existe, se omite.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1

PAUSE=1
[ "${1:-}" = "--yes" ] && PAUSE=0

TOTAL=6
N=0
step() { # step "título"
  N=$((N+1))
  printf '\n\033[1;36m[%d/%d] %s\033[0m\n' "$N" "$TOTAL" "$1"
}
ok()   { printf '  \033[32m✔ %s\033[0m\n' "$1"; }
skip() { printf '  \033[33m↷ %s (omitido)\033[0m\n' "$1"; }
next() {
  [ "$PAUSE" -eq 1 ] || return 0
  local a
  read -r -p "  Enter = siguiente paso, q = salir: " a || true
  [ "$a" = "q" ] && { echo "Detenido en el paso $N/$TOTAL."; exit 0; }
  return 0
}

step "Archivo .env"
if [ -f .env ]; then
  skip ".env ya existe"
else
  cp .env.example .env
  ok ".env creado desde .env.example — revisa y ajusta los valores"
fi
next

step "Llaves JWT (auth-service)"
if [ -f auth-service/keys/jwt-private.pem ] && [ -f auth-service/keys/jwt-public.pem ]; then
  skip "llaves ya existen"
else
  (cd auth-service && npm ci && npm run keys:generate)
  ok "llaves generadas en auth-service/keys/"
fi
next

step "Certificados TLS (AUTH <-> STEGO)"
if [ -d certs ] && [ -n "$(ls -A certs 2>/dev/null)" ]; then
  skip "certs/ ya tiene archivos"
else
  ./scripts/generate-certs.sh
  ok "certificados generados en certs/"
fi
next

step "Construir y levantar contenedores"
docker compose up -d --build
docker compose ps
ok "stack levantado"
next

step "Sembrar cuentas de demostración"
docker compose --profile seed run --rm auth-seed
ok "seed completado"
next

step "Verificar escenarios T01-T12"
./scripts/verificar-escenarios.sh
ok "verificación terminada"

printf '\nAUTH: http://localhost:3001 · STEGO: http://localhost:8000\n'
