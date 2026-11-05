#!/usr/bin/env bash
# Genera la CA interna y los certificados del canal AUTH <-> STEGO (TLS 1.3 + mTLS).
#
#   ./scripts/generate-certs.sh            -> ./certs/
#
#   ca.crt / ca.key        autoridad certificadora interna (la ca.key NO se despliega)
#   auth.crt / auth.key    servidor AUTH   (CN=auth, SAN: auth, localhost)
#   stego.crt / stego.key  cliente  STEGO  (CN=stego-service, uso clientAuth)
#
# Requiere Docker (usa la imagen alpine/openssl). No sobrescribe certificados existentes.
# Vigencia: 365 días; para rotar, borre ./certs y vuelva a ejecutar el script.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="certs"

if [ -f "$OUT/ca.crt" ]; then
  echo "Ya existen certificados en ./$OUT. No se sobrescriben (bórrelos para regenerar)."
  exit 1
fi

mkdir -p "$OUT"

# En Git Bash/Windows, pwd -W entrega la ruta que Docker Desktop entiende.
HOST_DIR="$( (cd "$OUT" && pwd -W 2>/dev/null) || (cd "$OUT" && pwd) )"

MSYS_NO_PATHCONV=1 docker run --rm -v "${HOST_DIR}:/certs" -w /certs --entrypoint sh alpine/openssl -ec '
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
    -keyout ca.key -out ca.crt -subj "/CN=KunturChat Internal CA" 2>/dev/null

  # Servidor: AUTH
  openssl req -newkey rsa:3072 -nodes -keyout auth.key -out auth.csr -subj "/CN=auth" 2>/dev/null
  printf "subjectAltName=DNS:auth,DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > auth.ext
  openssl x509 -req -in auth.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out auth.crt -days 365 -extfile auth.ext 2>/dev/null

  # Cliente: STEGO
  openssl req -newkey rsa:3072 -nodes -keyout stego.key -out stego.csr -subj "/CN=stego-service" 2>/dev/null
  printf "extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n" > stego.ext
  openssl x509 -req -in stego.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out stego.crt -days 365 -extfile stego.ext 2>/dev/null

  rm -f *.csr *.ext *.srl
  # Lectura para el usuario no root del contenedor (en producción usar Docker/K8s secrets con uid/mode).
  chmod 644 *.crt *.key
'

echo "Certificados generados en ./$OUT:"
ls -1 "$OUT"
echo
echo "AUTH presenta auth.crt; STEGO presenta stego.crt (CN=stego-service)."
echo "ca.key solo sirve para emitir certificados nuevos: guárdela fuera del despliegue."
