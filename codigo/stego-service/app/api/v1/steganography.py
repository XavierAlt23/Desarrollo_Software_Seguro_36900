import logging
import os
import time
from collections import defaultdict, deque
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile as StarletteUploadFile

from app.clients.auth_service import AuthDecision
from app.core.config import settings
from app.db.session import get_db
from app.models.analysis import Analysis
from app.schemas.analysis import AnalysisRead
from app.security.dependencies import authorize_analyze, authorize_read_result
from app.services import lsb_analysis as lsb
from app.services.file_validation import validate_image_upload

router = APIRouter(prefix="/steganography", tags=["Steganography"])

audit = logging.getLogger("stego.audit")

ADMIN_ROLE = "ADMIN"

# Política aplicada según el resultado
POLICY_NONE = "ninguna"
POLICY_QUARANTINE = "cuarentena"
POLICY_WARNING = "advertencia"
POLICY_REJECT = "rechazo"

# Límite por usuario (el análisis consume CPU). En memoria: suficiente
# para una instancia; con varias réplicas debe moverse a un almacén común.
_RATE_WINDOW_SECONDS = 60
_recent_calls: dict[UUID, deque[float]] = defaultdict(deque)


def _check_rate_limit(user_id: UUID) -> None:
    now = time.monotonic()
    calls = _recent_calls[user_id]
    while calls and now - calls[0] > _RATE_WINDOW_SECONDS:
        calls.popleft()
    if len(calls) >= settings.ANALYZE_RATE_LIMIT_PER_MINUTE:
        audit.warning("event=rate_limited user_id=%s", user_id)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Demasiados análisis solicitados. Intente más tarde",
            headers={"Retry-After": str(_RATE_WINDOW_SECONDS)},
        )
    calls.append(now)


def _policy_for(result_status: str) -> str:
    return {
        lsb.STATUS_CLEAN: POLICY_NONE,
        lsb.STATUS_INCONCLUSIVE: POLICY_WARNING,
        lsb.STATUS_SUSPECT: POLICY_QUARANTINE,
    }.get(result_status, POLICY_REJECT)


def _store_in_quarantine(data: bytes) -> str:
    """
    Guarda los bytes con nombre aleatorio, sin extensión, fuera de
    cualquier ruta servida. Devuelve la ruta relativa al almacén.
    """
    directory = os.path.join(settings.STORAGE_DIR, "quarantine")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    name = f"{uuid4().hex}.bin"
    path = os.path.join(directory, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return os.path.join("quarantine", name)


@router.post(
    "/analyze",
    response_model=AnalysisRead,
    status_code=status.HTTP_201_CREATED,
    summary="Analizar una imagen PNG/BMP en busca de LSB",
    description=(
        "Requiere rol ADMIN o ANALYST (decisión vigente de AUTH). "
        "Cuerpo multipart/form-data con el campo `file`. "
        "El resultado es un indicio, no una prueba definitiva."
    ),
    responses={
        401: {"description": "Token ausente, inválido o expirado"},
        403: {"description": "Sin permiso"},
        413: {"description": "Archivo demasiado grande"},
        415: {"description": "Formato no admitido"},
        422: {"description": "Imagen corrupta"},
        429: {"description": "Límite de solicitudes"},
        503: {"description": "AUTH no disponible: no se procesa nada"},
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {"file": {"type": "string", "format": "binary"}},
                    }
                }
            },
        }
    },
)
async def analyze_image(
    request: Request,
    decision: AuthDecision = Depends(authorize_analyze),
    db: Session = Depends(get_db),
):
    # Llegar aquí significa que AUTH autorizó. Solo ahora se lee el
    # cuerpo: nada se procesa antes de la decisión.
    _check_rate_limit(decision.subject_id)

    try:
        form = await request.form(max_files=1, max_fields=5)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Cuerpo multipart inválido",
        )

    upload = form.get("file")
    if not isinstance(upload, StarletteUploadFile):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Falta el campo de archivo `file`",
        )

    try:
        image = await validate_image_upload(
            upload,
            max_bytes=settings.MAX_UPLOAD_BYTES,
            max_pixels=settings.MAX_IMAGE_PIXELS,
        )
    except HTTPException as exc:
        audit.warning(
            "event=upload_rejected user_id=%s http_status=%s",
            decision.subject_id,
            exc.status_code,
        )
        raise
    finally:
        await upload.close()

    try:
        result = await run_in_threadpool(
            lsb.analyze_lsb,
            image.pixels,
            settings.LSB_THRESHOLD_SUSPECT,
            settings.LSB_THRESHOLD_INCONCLUSIVE,
        )
    except Exception:
        # Falla cerrada: si el análisis no se puede completar, el resultado
        # es `error`, la política es rechazo y el archivo no se publica.
        audit.exception(
            "event=analysis_failed user_id=%s sha256=%s",
            decision.subject_id,
            image.sha256,
        )
        result = lsb.LsbResult(
            status=lsb.STATUS_ERROR,
            score=0.0,
            threshold_suspect=settings.LSB_THRESHOLD_SUSPECT,
            threshold_inconclusive=settings.LSB_THRESHOLD_INCONCLUSIVE,
            indicators={
                "error": "analysis_failed",
                "threshold": settings.LSB_THRESHOLD_SUSPECT,
            },
        )

    action = _policy_for(result.status)
    indicators = dict(result.indicators)
    if image.notes:
        indicators["notes"] = image.notes
    indicators["image"] = {
        "format": image.fmt,
        "width": int(image.pixels.shape[1]),
        "height": int(image.pixels.shape[0]),
    }

    # Solo se retiene el archivo cuando hay indicio o duda; los limpios
    # se descartan (queda el hash SHA-256 como evidencia).
    quarantine_path = None
    if action in (POLICY_QUARANTINE, POLICY_WARNING) or result.status == lsb.STATUS_ERROR:
        quarantine_path = _store_in_quarantine(image.data)

    record = Analysis(
        user_id=decision.subject_id,
        filename=image.safe_filename,
        sha256=image.sha256,
        content_type=image.content_type,
        size_bytes=len(image.data),
        technique=lsb.TECHNIQUE,
        indicators=indicators,
        status=result.status,
        action=action,
        limitations=lsb.LIMITATIONS,
        quarantine_path=quarantine_path,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    audit.info(
        "event=analysis_done analysis_id=%s user_id=%s sha256=%s status=%s action=%s score=%s",
        record.id,
        record.user_id,
        record.sha256,
        record.status,
        record.action,
        result.score,
    )

    return _to_read(record)


@router.get(
    "/results/{analysis_id}",
    response_model=AnalysisRead,
    summary="Consultar un resultado de análisis",
    description=(
        "RBAC vigente y propiedad del recurso: solo el solicitante "
        "original o un ADMIN pueden consultarlo."
    ),
    responses={
        401: {"description": "Token ausente, inválido o expirado"},
        403: {"description": "Sin permiso o recurso ajeno"},
        404: {"description": "Análisis inexistente"},
        503: {"description": "AUTH no disponible"},
    },
)
async def get_result(
    analysis_id: UUID,
    decision: AuthDecision = Depends(authorize_read_result),
    db: Session = Depends(get_db),
):
    record = db.get(Analysis, analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Análisis no encontrado")

    is_owner = record.user_id == decision.subject_id
    is_admin = ADMIN_ROLE in {r.upper() for r in decision.roles}
    if not (is_owner or is_admin):
        audit.warning(
            "event=result_denied analysis_id=%s user_id=%s",
            analysis_id,
            decision.subject_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No puede consultar un análisis que no le pertenece",
        )

    return _to_read(record)


def _to_read(record: Analysis) -> AnalysisRead:
    return AnalysisRead(
        analysis_id=record.id,
        user_id=record.user_id,
        filename=record.filename,
        sha256=record.sha256,
        technique=record.technique,
        status=record.status,
        indicators=record.indicators,
        action=record.action,
        limitations=record.limitations,
        created_at=record.created_at,
    )
