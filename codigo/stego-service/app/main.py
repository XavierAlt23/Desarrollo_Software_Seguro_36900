import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.api import api_router
from app.clients.auth_service import build_auth_client
from app.core.config import settings
from app.db.session import SessionLocal, init_db
from app.services.quarantine import purge_expired

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("stego")

# Margen para los encabezados multipart sobre el tamaño máximo del archivo
_MULTIPART_OVERHEAD = 64 * 1024


def _purge_quarantine_once() -> None:
    db = SessionLocal()
    try:
        removed = purge_expired(db)
        if removed:
            logger.info("cuarentena: %s archivo(s) vencido(s) eliminados", removed)
    except Exception:  # la limpieza nunca debe tumbar el servicio
        logger.exception("falló la limpieza de la cuarentena")
    finally:
        db.close()


async def _purge_loop() -> None:
    while True:
        await run_in_threadpool(_purge_quarantine_once)
        await asyncio.sleep(settings.QUARANTINE_PURGE_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()

    # Falla al iniciar si se exige TLS y la configuración no lo cumple
    app.state.auth_client = build_auth_client()
    purge_task = asyncio.create_task(_purge_loop())
    logger.info("STEGO iniciado (auth=%s)", settings.AUTH_SERVICE_URL)
    try:
        yield
    finally:
        purge_task.cancel()
        await app.state.auth_client.aclose()
        logger.info("STEGO detenido")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Microservicio de detección de esteganografía (LSB) en PNG/BMP",
    lifespan=lifespan,
    docs_url="/docs" if settings.ENABLE_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.ENABLE_DOCS else None,
)

if settings.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()],
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Request-Id"],
        allow_credentials=False,
        max_age=86400,
    )


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Límite de tamaño ANTES de leer el cuerpo
    if request.method in ("POST", "PUT", "PATCH"):
        length = request.headers.get("content-length")
        if length is None:
            return JSONResponse(
                status_code=411, content={"detail": "Se requiere Content-Length"}
            )
        try:
            too_big = int(length) > settings.MAX_UPLOAD_BYTES + _MULTIPART_OVERHEAD
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Content-Length inválido"})
        if too_big:
            return JSONResponse(
                status_code=413,
                content={"detail": "La solicitud supera el tamaño máximo permitido"},
            )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok", "service": settings.APP_NAME}


app.include_router(api_router, prefix=settings.API_PREFIX)
