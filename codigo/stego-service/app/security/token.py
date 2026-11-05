"""
Verificación criptográfica local opcional del JWT.

Solo se activa con JWT_PUBLIC_KEY / JWT_PUBLIC_KEY_PATH (firma
asimétrica). STEGO nunca recibe la clave privada de AUTH. Con una clave
simétrica compartida (HS256) STEGO podría falsificar tokens, por eso se
rechaza ese algoritmo aquí.
"""

from functools import lru_cache
from pathlib import Path

import jwt
from fastapi import HTTPException, status

from app.core.config import settings

_FORBIDDEN_ALGORITHMS = {"NONE", "HS256", "HS384", "HS512"}


@lru_cache(maxsize=1)
def _public_key() -> str:
    if settings.JWT_PUBLIC_KEY:
        return settings.JWT_PUBLIC_KEY
    if settings.JWT_PUBLIC_KEY_PATH:
        return Path(settings.JWT_PUBLIC_KEY_PATH).read_text(encoding="utf-8")
    return ""


def verify_token_signature(token: str) -> None:
    try:
        key = _public_key()
    except OSError:
        # Verificación pedida pero la clave no se puede leer: no se
        # continúa sin verificar.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Configuración de verificación de tokens inválida",
        )

    if not key:
        return

    algorithms = [a.strip() for a in settings.JWT_ALGORITHMS.split(",") if a.strip()]
    if not algorithms or any(a.upper() in _FORBIDDEN_ALGORITHMS for a in algorithms):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Configuración de verificación de tokens inválida",
        )

    options = {"require": ["exp", "sub"]}
    kwargs = {}
    if settings.JWT_ISSUER:
        kwargs["issuer"] = settings.JWT_ISSUER
    if settings.JWT_AUDIENCE:
        kwargs["audience"] = settings.JWT_AUDIENCE
    else:
        options["verify_aud"] = False

    try:
        jwt.decode(token, key, algorithms=algorithms, options=options, **kwargs)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o sesión expirada",
            headers={"WWW-Authenticate": "Bearer"},
        )
