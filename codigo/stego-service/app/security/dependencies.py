import logging
from uuid import UUID

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.clients.auth_service import AuthDecision, check_authorization
from app.security.token import verify_token_signature

audit = logging.getLogger("stego.audit")

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description="JWT emitido por AUTH",
    auto_error=False,
)

ACTION_ANALYZE = "steganography.analyze"
ACTION_READ_RESULT = "steganography.results.read"


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _extract_token(credentials: HTTPAuthorizationCredentials | None) -> str:
    if credentials is None:
        raise _unauthorized("Se requiere un token de acceso")
    if credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise _unauthorized("Esquema de autenticación inválido")
    return credentials.credentials


async def _authorize(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    action: str,
    resource_id: str | None,
) -> AuthDecision:
    client_ip = request.client.host if request.client else "-"
    try:
        token = _extract_token(credentials)

        # Verificación criptográfica local (si hay clave pública) antes de
        # gastar una llamada a AUTH. Rechaza tokens manipulados o vencidos.
        verify_token_signature(token)

        decision = await check_authorization(
            client=request.app.state.auth_client,
            token=token,
            action=action,
            resource_id=resource_id,
            request_id=request.headers.get("X-Request-Id"),
        )

        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No posee los permisos requeridos para esta operación",
            )
    except HTTPException as exc:
        # Nunca se registra el token, ni siquiera parcialmente
        audit.warning(
            "event=access_denied action=%s http_status=%s ip=%s",
            action,
            exc.status_code,
            client_ip,
        )
        raise

    return decision


async def authorize_analyze(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> AuthDecision:
    """ADMIN o ANALYST (la decisión la toma AUTH con roles vigentes)."""
    return await _authorize(request, credentials, ACTION_ANALYZE, None)


async def authorize_read_result(
    analysis_id: UUID,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> AuthDecision:
    """RBAC vigente; la propiedad del recurso se verifica en el endpoint."""
    return await _authorize(request, credentials, ACTION_READ_RESULT, str(analysis_id))
