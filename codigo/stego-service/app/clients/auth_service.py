"""
Cliente de AUTH. STEGO no consulta la base de datos de AUTH: pide una
decisión de autorización vigente por cada operación protegida.

Contrato (POST /internal/authorization/check), ver README:

  Cabeceras : X-Service-Key: <SERVICE_API_KEY de STEGO>
  Petición  : {"subject_token": "<JWT>", "action": "...", "resource_id": null}
  Respuesta : {"subject_id": "<uuid>", "action": "...", "allowed": true,
               "reason": "...", "roles": ["ANALYST"]}

Denegación por defecto: cualquier fallo de comunicación, respuesta
inválida o ausencia de decisión verificable termina en rechazo y el
archivo NO se procesa.
"""

import logging
import ssl
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, ValidationError

from app.core.config import settings

logger = logging.getLogger("stego.auth_client")


class AuthDecision(BaseModel):
    subject_id: UUID
    action: str
    allowed: bool
    reason: str | None = None
    roles: list[str] = []


def build_auth_client() -> httpx.AsyncClient:
    """
    Cliente hacia AUTH. Si hay certificados configurados, usa TLS 1.3 con
    autenticación mutua: verifica el certificado de AUTH contra la CA
    interna (y su nombre de host) y presenta el certificado de cliente.
    """
    url = settings.AUTH_SERVICE_URL.rstrip("/")
    has_client_cert = bool(settings.AUTH_CLIENT_CERT_PATH and settings.AUTH_CLIENT_KEY_PATH)

    if settings.AUTH_REQUIRE_TLS:
        if not url.lower().startswith("https://"):
            raise RuntimeError("AUTH_REQUIRE_TLS=true exige que AUTH_SERVICE_URL sea https://")
        if not has_client_cert:
            raise RuntimeError(
                "AUTH_REQUIRE_TLS=true exige AUTH_CLIENT_CERT_PATH y AUTH_CLIENT_KEY_PATH"
            )

    verify: ssl.SSLContext | bool = True
    if url.lower().startswith("https://"):
        context = ssl.create_default_context(
            cafile=settings.AUTH_CA_CERT_PATH or None
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if has_client_cert:
            context.load_cert_chain(
                settings.AUTH_CLIENT_CERT_PATH, settings.AUTH_CLIENT_KEY_PATH
            )
        verify = context

    return httpx.AsyncClient(
        base_url=url,
        timeout=httpx.Timeout(settings.AUTH_TIMEOUT_SECONDS, connect=2.0),
        follow_redirects=False,
        verify=verify,
    )


def _unavailable(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)


async def check_authorization(
    client: httpx.AsyncClient,
    token: str,
    action: str,
    resource_id: str | None,
    request_id: str | None,
) -> AuthDecision:
    headers = {"X-Service-Key": settings.SERVICE_API_KEY}
    if request_id:
        headers["X-Request-Id"] = request_id[:64]

    body = {
        "subject_token": token,
        "action": action,
        "resource_id": resource_id,
    }

    try:
        response = await client.post(
            settings.AUTH_AUTHZ_CHECK_PATH, json=body, headers=headers
        )
    except httpx.TimeoutException:
        logger.warning("authz_check timeout action=%s", action)
        raise _unavailable("El servicio de autenticación no respondió a tiempo")
    except httpx.RequestError:
        logger.warning("authz_check unreachable action=%s", action)
        raise _unavailable("El servicio de autenticación no está disponible")

    if response.status_code == 401:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o sesión expirada",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if response.status_code == 403:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Acceso denegado")

    # 401/403 del propio canal de servicio (clave de STEGO rechazada) o
    # cualquier otro código inesperado: sin decisión verificable.
    if response.status_code != 200:
        logger.error("authz_check unexpected_status=%s", response.status_code)
        raise _unavailable("No se pudo obtener una autorización verificable")

    try:
        decision = AuthDecision.model_validate(response.json())
    except (ValueError, ValidationError):
        logger.error("authz_check invalid_response")
        raise _unavailable("Respuesta inválida del servicio de autenticación")

    if decision.action != action:
        logger.error("authz_check action_mismatch")
        raise _unavailable("Respuesta inválida del servicio de autenticación")

    return decision
