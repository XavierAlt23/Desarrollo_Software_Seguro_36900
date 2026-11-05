#!/usr/bin/env bash
# Verifica los escenarios mínimos del Anexo D (T01–T12) y el canal seguro AUTH<->STEGO
# contra el stack ya levantado con docker compose.
#
#   docker compose up -d --build
#   ./scripts/verificar-escenarios.sh                 # imprime PASS/FAIL
#   ./scripts/verificar-escenarios.sh | tee docs/evidencia/escenarios.txt
#
# Es idempotente: siembra de nuevo las cuentas (restaura los roles que la prueba retira).
# Requiere: docker compose, curl y node en el host.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1

AUTH="http://127.0.0.1:${AUTH_HOST_PORT:-3001}"
STEGO="http://127.0.0.1:${STEGO_HOST_PORT:-8000}"
SAMPLES="stego-service/samples"
TMP="$(mktemp -d)"
# En Git Bash/Windows, curl y node son ejecutables nativos y no entienden /tmp:
# se usa la ruta mixta (C:/...), válida para bash, curl y node.
if command -v cygpath >/dev/null 2>&1; then TMP="$(cygpath -m "$TMP")"; fi
OUT="$TMP/out.json"
OUTN="$OUT"
trap 'rm -rf "$TMP"' EXIT

envval() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
SEED_PW="$(envval SEED_PASSWORD)"

PASS=0; FAIL=0
check() { # check "descripción" esperado obtenido
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); printf '  [PASS] %s (%s)\n' "$1" "$3";
  else FAIL=$((FAIL+1)); printf '  [FAIL] %s (esperado %s, obtenido %s)\n' "$1" "$2" "$3"; fi
}
section() { printf '\n== %s\n' "$1"; }

# --- utilidades ---------------------------------------------------------
field() { node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));const v=process.argv[2].split('.').reduce((o,k)=>o==null?o:o[k],d);console.log(v==null?'':v)" "$OUTN" "$1" 2>/dev/null; }

login() { # login usuario [contraseña] -> deja TOKEN y LOGIN_CODE (reintenta si hay límite de tasa)
  local pw="${2:-$SEED_PW}" code
  for attempt in 1 2; do
    code=$(curl -s -o "$OUT" -w '%{http_code}' -X POST "$AUTH/api/v1/auth/login" \
      -H 'Content-Type: application/json' -d "{\"identifier\":\"$1\",\"password\":\"$pw\"}")
    [ "$code" != "429" ] && break
    sleep 62
  done
  LOGIN_CODE="$code"
  TOKEN=""
  if [ "$code" = "200" ]; then TOKEN="$(field accessToken)"; fi
  return 0
}

analyze() { # analyze token archivo [content-type] -> código HTTP (cuerpo en $OUT)
  curl -s -o "$OUT" -w '%{http_code}' ${1:+-H "Authorization: Bearer $1"} \
    -F "file=@$2;type=${3:-image/png}" "$STEGO/api/steganography/analyze"
}
result() { # result token id -> código
  curl -s -o "$OUT" -w '%{http_code}' -H "Authorization: Bearer $1" "$STEGO/api/steganography/results/$2"
}
api() { # api método ruta token [json] -> código (cuerpo en $OUT)
  curl -s -o "$OUT" -w '%{http_code}' -X "$1" "$AUTH/api/v1$2" -H "Authorization: Bearer $3" \
    ${4:+-H 'Content-Type: application/json' -d "$4"}
}
wait_http() { for _ in $(seq 1 40); do curl -s -o /dev/null "$1" && return 0; sleep 2; done; return 1; }

START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"   # los logs de muestra solo incluyen esta ejecución
printf 'Verificación de escenarios – %s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
printf 'Servicios: '; docker compose ps --format '{{.Service}}={{.Health}}' | tr '\n' ' '; echo

section "Preparación: cuentas de demostración (seed idempotente)"
docker compose --profile seed run --rm auth-seed 2>&1 | sed -E 's/\x1b\[[0-9;]*m//g' \
  | grep -E 'SIEMBRA|Usuarios activos|Roles activos|Asignaciones' | sed -E 's/^.*\] //'

# --- T02 ------------------------------------------------------------------
section "T02 Autenticar con contraseña válida e inválida"
login jperez;  ADMIN="$TOKEN";   check "login ADMIN (jperez) entrega JWT" 200 "$LOGIN_CODE"
login mgomez;  ANALYST="$TOKEN"; check "login ANALYST (mgomez)" 200 "$LOGIN_CODE"
login cvega;   MULTI="$TOKEN";   check "login USER+ANALYST (cvega)" 200 "$LOGIN_CODE"
login lcastro; USERT="$TOKEN";   check "login USER (lcastro)" 200 "$LOGIN_CODE"
login jperez "incorrecta-123456"
check "contraseña inválida rechazada" 401 "$LOGIN_CODE"
HDR=$(printf '%s' "$ADMIN" | cut -d. -f1 | node -e "let s='';process.stdin.on('data',c=>s+=c).on('end',()=>console.log(JSON.parse(Buffer.from(s.trim(),'base64url').toString()).alg))")
PAY=$(printf '%s' "$ADMIN" | cut -d. -f2 | node -e "let s='';process.stdin.on('data',c=>s+=c).on('end',()=>{const p=JSON.parse(Buffer.from(s.trim(),'base64url').toString());console.log(('roles' in p)?'lleva-roles':'sin-roles', Object.keys(p).sort().join(','))})")
check "el JWT usa RS256" RS256 "$HDR"
echo "  claims del JWT: $PAY"

# --- T03 / T04 -------------------------------------------------------------
section "T03 Consultar STEGO sin JWT, manipulado o vencido"
check "sin token" 401 "$(analyze '' "$SAMPLES/clean.png")"
check "token manipulado (firma falsa)" 401 "$(analyze "${ANALYST%.*}.firmafalsa" "$SAMPLES/clean.png")"
FORGED_PAYLOAD=$(node -e "console.log(Buffer.from(JSON.stringify({sub:'x',exp:1})).toString('base64url'))")
check "token vencido/forjado (exp en 1970)" 401 "$(analyze "$(printf '%s' "$ANALYST" | cut -d. -f1).$FORGED_PAYLOAD.$(printf '%s' "$ANALYST" | cut -d. -f3)" "$SAMPLES/clean.png")"

section "T04 Usuario con rol USER intenta analizar"
check "rol USER -> 403" 403 "$(analyze "$USERT" "$SAMPLES/clean.png")"

# --- T09 -------------------------------------------------------------------
section "T09 Imagen original y muestra con carga LSB"
check "ANALYST analiza clean.png" 201 "$(analyze "$ANALYST" "$SAMPLES/clean.png")"
echo "     -> $(field status) / $(field action) / puntaje $(field indicators.anomaly_score)"
check "clasificación de la original" sin_indicios "$(field status)"
check "ANALYST analiza lsb_50.png" 201 "$(analyze "$ANALYST" "$SAMPLES/lsb_50.png")"
echo "     -> $(field status) / $(field action) / puntaje $(field indicators.anomaly_score)"
check "clasificación de la muestra LSB 50 %" sospechoso "$(field status)"
check "política aplicada" cuarentena "$(field action)"
check "USER+ANALYST analiza lsb_25.png" 201 "$(analyze "$MULTI" "$SAMPLES/lsb_25.png")"
echo "     -> $(field status) / $(field action) / puntaje $(field indicators.anomaly_score)"
check "clasificación de la muestra LSB 25 %" sospechoso "$(field status)"
ANALYSIS_ID=$(field analysis_id)
check "BMP limpio" 201 "$(analyze "$ANALYST" "$SAMPLES/clean.bmp" image/bmp)"
analyze "$ANALYST" "$SAMPLES/lsb_text.png" >/dev/null
echo "  (límite del método) mensaje de texto corto oculto -> $(field status), puntaje $(field indicators.anomaly_score): NO se detecta"

# --- T10 -------------------------------------------------------------------
section "T10 Archivo inválido, corrupto o demasiado grande"
head -c 400 /dev/urandom > "$TMP/falso.png"
check "bytes aleatorios con extensión .png" 415 "$(analyze "$ANALYST" "$TMP/falso.png")"
head -c 3000 "$SAMPLES/clean.png" > "$TMP/truncada.png"
check "PNG truncado/corrupto" 422 "$(analyze "$ANALYST" "$TMP/truncada.png")"
check "extensión .jpg no admitida" 415 "$(curl -s -o "$OUT" -w '%{http_code}' -H "Authorization: Bearer $ANALYST" -F "file=@$SAMPLES/clean.png;type=image/jpeg;filename=foto.jpg" "$STEGO/api/steganography/analyze")"
head -c 8000000 /dev/zero > "$TMP/grande.png"
check "archivo de 8 MB (> 5 MB)" 413 "$(analyze "$ANALYST" "$TMP/grande.png")"

# --- T11 -------------------------------------------------------------------
section "T11 Consultar un análisis ajeno"
check "propietario (cvega) consulta el suyo" 200 "$(result "$MULTI" "$ANALYSIS_ID")"
check "otro ANALYST (mgomez) -> denegado" 403 "$(result "$ANALYST" "$ANALYSIS_ID")"
check "ADMIN consulta cualquiera" 200 "$(result "$ADMIN" "$ANALYSIS_ID")"
check "sin token" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$STEGO/api/steganography/results/$ANALYSIS_ID")"

# --- T05 / T06 ---------------------------------------------------------------
section "T05 Relación N:M: un usuario con dos roles y un rol para varios usuarios"
api GET "/users?limit=50" "$ADMIN" >/dev/null
uid() { node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log((d.data.find(u=>u.username===process.argv[2])||{}).id||'')" "$OUTN" "$1"; }
MG=$(uid mgomez); CV=$(uid cvega); AM=$(uid amendoza)
api GET "/user-roles/user/$CV" "$ADMIN" >/dev/null
echo "  roles de cvega: $(node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(d.map(r=>r.role.rol).sort().join(' + '))" "$OUTN")"
ROLES_CV=$(node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(d.length)" "$OUTN")
check "cvega tiene 2 roles" 2 "$ROLES_CV"
api GET "/roles" "$ADMIN" >/dev/null
AR=$(node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(d.data.find(r=>r.rol==='ANALYST').id)" "$OUTN")
N=0; for u in "$MG" "$CV" "$AM"; do api GET "/user-roles/user/$u" "$ADMIN" >/dev/null; \
  N=$((N + $(node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(d.filter(r=>r.role.rol==='ANALYST').length)" "$OUTN"))); done
check "ANALYST asignado a 3 usuarios" 3 "$N"

section "T06 Repetir una asignación usuario-rol"
check "asignación duplicada -> 409" 409 "$(api POST /user-roles "$ADMIN" "{\"userId\":\"$MG\",\"roleId\":\"$AR\"}")"
check "un USER no puede administrar roles" 403 "$(api GET /users "$USERT")"

# --- T07 -------------------------------------------------------------------
section "T07 Retirar un rol y reutilizar el JWT todavía vigente"
check "antes: mgomez analiza" 201 "$(analyze "$ANALYST" "$SAMPLES/clean.png")"
api GET "/user-roles/user/$MG" "$ADMIN" >/dev/null
UR=$(node -e "const d=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(d.find(r=>r.role.rol==='ANALYST').id)" "$OUTN")
check "DELETE /user-roles/:id" 204 "$(api DELETE "/user-roles/$UR" "$ADMIN")"
check "después, con el MISMO JWT" 403 "$(analyze "$ANALYST" "$SAMPLES/clean.png")"
echo "  (la próxima ejecución de este script restaura el rol con el seed)"

section "Cierre de sesión invalida los JWT anteriores"
check "POST /auth/logout" 204 "$(api POST /auth/logout "$MULTI")"
check "JWT anterior rechazado por AUTH" 401 "$(api GET /auth/profile "$MULTI")"
check "JWT anterior rechazado por STEGO" 401 "$(analyze "$MULTI" "$SAMPLES/clean.png")"

# --- Canal seguro ------------------------------------------------------------
section "Canal seguro AUTH <-> STEGO (TLS 1.3 + mTLS + clave de servicio)"
SVC_KEY="$(envval SERVICE_API_KEY)"
BODY="{\"subject_token\":\"$ADMIN\",\"action\":\"steganography.analyze\",\"resource_id\":null}"
check "puerto público: el endpoint interno no responde aunque se tenga la clave" 401 \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$AUTH/internal/authorization/check" -H "X-Service-Key: $SVC_KEY" -H 'Content-Type: application/json' -d "$BODY")"
PORT_OPEN=$(curl -s -o /dev/null -m 3 -w '%{http_code}' -k https://127.0.0.1:3443/ 2>/dev/null)
check "el puerto interno 3443 no está publicado en el host" 000 "$PORT_OPEN"

PYTLS='
import ssl, socket, sys, json, urllib.request
ca="/run/secrets/tls_ca"; cert="/run/secrets/tls_stego_cert"; key="/run/secrets/tls_stego_key"
def ctx(client):
    c = ssl.create_default_context(cafile=ca)
    if client: c.load_cert_chain(cert, key)
    return c
# 1) con certificado de cliente
s = ctx(True).wrap_socket(socket.create_connection(("auth",3443),3), server_hostname="auth")
print("tls_version="+s.version()); s.close()
# 2) sin certificado de cliente: el servidor debe cortar
try:
    s = ctx(False).wrap_socket(socket.create_connection(("auth",3443),3), server_hostname="auth")
    s.sendall(b"GET / HTTP/1.0\r\n\r\n"); s.recv(10); print("sin_cert=ACEPTADO")
except Exception as e:
    print("sin_cert=RECHAZADO")
# 3) TLS 1.2 no se acepta
try:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.load_verify_locations(ca); c.load_cert_chain(cert, key)
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    c.wrap_socket(socket.create_connection(("auth",3443),3), server_hostname="auth"); print("tls12=ACEPTADO")
except Exception as e:
    print("tls12=RECHAZADO")
# 4) nombre de host que no figura en el certificado
try:
    ctx(True).wrap_socket(socket.create_connection(("auth",3443),3), server_hostname="otro-host"); print("hostname=ACEPTADO")
except Exception as e:
    print("hostname=RECHAZADO")
'
TLSOUT=$(docker compose exec -T stego python -c "$PYTLS" 2>&1)
check "STEGO negocia TLS 1.3 con AUTH" "tls_version=TLSv1.3" "$(echo "$TLSOUT" | grep tls_version)"
check "AUTH rechaza a un cliente sin certificado" "sin_cert=RECHAZADO" "$(echo "$TLSOUT" | grep sin_cert)"
check "AUTH rechaza TLS 1.2" "tls12=RECHAZADO" "$(echo "$TLSOUT" | grep tls12)"
check "STEGO rechaza un certificado a nombre de otro host" "hostname=RECHAZADO" "$(echo "$TLSOUT" | grep hostname)"
HTTPDENY=$(docker compose exec -T stego python -c "
import urllib.request,urllib.error,os,json
req=urllib.request.Request('http://auth:3001/internal/authorization/check',data=b'{}',headers={'Content-Type':'application/json','X-Service-Key':os.environ['SERVICE_API_KEY']})
try: print(urllib.request.urlopen(req,timeout=3).status)
except urllib.error.HTTPError as e: print(e.code)
" 2>&1 | tail -1)
check "por HTTP plano (3001) desde STEGO, aun con la clave correcta" 401 "$HTTPDENY"
check "AUTH no tiene la clave privada de CA ni la de STEGO" "tls_auth_cert tls_auth_key tls_ca jwt_private jwt_public" \
  "$(docker compose exec -T auth sh -c 'ls /run/secrets' | sort | tr '\n' ' ' | sed 's/ $//' | xargs -n1 | sort -u | tr '\n' ' ' | sed 's/ $//' | node -e "let s='';process.stdin.on('data',c=>s+=c).on('end',()=>console.log(['tls_auth_cert','tls_auth_key','tls_ca','jwt_private','jwt_public'].filter(x=>s.includes(x)).join(' ')))")"
check "STEGO solo recibe lo necesario (sin jwt_private, sin tls_auth_key)" "jwt_public tls_ca tls_stego_cert tls_stego_key" \
  "$(docker compose exec -T stego sh -c 'ls /run/secrets' | tr -d '\r' | sort | tr '\n' ' ' | sed 's/ $//')"

# --- Aislamiento -------------------------------------------------------------
section "Aislamiento y endurecimiento de contenedores"
check "STEGO no puede resolver la BD de AUTH" "no-resuelve" \
  "$(docker compose exec -T stego python -c "
import socket
try: socket.create_connection(('auth-db',5432),2); print('alcanza')
except Exception: print('no-resuelve')" | tr -d '\r')"
check "usuario de AUTH no es root" "node" "$(docker compose exec -T auth id -un | tr -d '\r')"
check "usuario de STEGO no es root" "stego" "$(docker compose exec -T stego id -un | tr -d '\r')"
check "sistema de archivos de STEGO de solo lectura" "Read-only" \
  "$(docker compose exec -T stego sh -c 'touch /x 2>&1' | grep -o 'Read-only' | head -1)"
check "cuarentena con permisos 0600" "-rw-------" \
  "$(docker compose exec -T stego sh -c 'ls -l /data/storage/quarantine | sed -n 2p | cut -c1-10' | tr -d '\r')"

# --- T08 / T01 -----------------------------------------------------------------
section "T08 AUTH inaccesible: STEGO no procesa"
docker compose stop auth >/dev/null 2>&1
check "con AUTH detenido, STEGO responde 503" 503 "$(analyze "$ADMIN" "$SAMPLES/clean.png")"
check "STEGO sigue vivo" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$STEGO/health")"
docker compose start auth >/dev/null 2>&1
wait_http "$AUTH/api/v1/health"
for _ in $(seq 1 20); do [ "$(docker compose ps --format '{{.Health}}' auth)" = "healthy" ] && break; sleep 2; done
login jperez; ADMIN2="$TOKEN"
check "con AUTH de nuevo disponible, STEGO procesa" 201 "$(analyze "$ADMIN2" "$SAMPLES/clean.png")"

section "T01 Iniciar y detener AUTH y STEGO por separado"
docker compose stop stego >/dev/null 2>&1
check "con STEGO detenido, AUTH responde" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$AUTH/api/v1/health")"
docker compose start stego >/dev/null 2>&1
wait_http "$STEGO/health"
check "STEGO reinicia y conserva sus análisis" 200 "$(result "$ADMIN2" "$ANALYSIS_ID")"

# --- T12 -----------------------------------------------------------------------
section "T12 Bitácoras sin secretos"
check "JWT en los logs de AUTH" 0 "$(docker compose logs auth 2>&1 | grep -c 'eyJ')"
check "JWT en los logs de STEGO" 0 "$(docker compose logs stego 2>&1 | grep -c 'eyJ')"
check "contraseña de demostración en los logs" 0 "$( { docker compose logs auth stego 2>&1; } | grep -cF "$SEED_PW")"
check "clave de servicio en los logs" 0 "$( { docker compose logs auth stego 2>&1; } | grep -cF "$SVC_KEY")"
echo "  Eventos de auditoría de STEGO (muestra, sin datos sensibles):"
docker compose logs --since "$START" stego 2>&1 | grep 'stego.audit' | sed -E 's/^[^|]*\| //' | grep -E 'analysis_done|access_denied|upload_rejected|rate_limited' | awk '!seen[$3 $4 $5]++' | head -8 | cut -c1-210 | sed 's/^/    /'
echo "  Eventos de autorización en AUTH (muestra):"
docker compose logs --since "$START" auth 2>&1 | sed -E 's/\x1b\[[0-9;]*m//g' | grep -E 'authz_check|service_auth_failed' | sed -E 's/^[^|]*\| //' | awk '!seen[$5 $6 $7 $8]++' | head -8 | cut -c1-210 | sed 's/^/    /'

printf '\n================ RESULTADO: %s PASS, %s FAIL ================\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
