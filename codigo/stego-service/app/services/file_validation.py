"""
Validación de archivos recibidos de clientes no confiables.

Orden de las comprobaciones (de la más barata a la más costosa):
  1. extensión permitida
  2. tipo de contenido declarado
  3. tamaño (lectura acotada, nunca se carga sin límite)
  4. firma real (magic bytes) coherente con la extensión
  5. decodificación completa con Pillow y límite de píxeles

El archivo jamás se ejecuta ni se sirve; solo se decodifica como imagen.
"""

import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import PurePath

import numpy as np
from fastapi import HTTPException, UploadFile, status
from PIL import Image, UnidentifiedImageError

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
BMP_SIGNATURE = b"BM"

ALLOWED_EXTENSIONS = {".png": "png", ".bmp": "bmp"}
ALLOWED_CONTENT_TYPES = {
    "png": {"image/png"},
    "bmp": {"image/bmp", "image/x-ms-bmp", "image/x-bmp"},
}

_CHUNK = 64 * 1024


@dataclass
class ValidatedImage:
    data: bytes
    sha256: str
    fmt: str  # "png" | "bmp"
    content_type: str
    safe_filename: str
    pixels: np.ndarray  # (alto, ancho, canales) uint8
    notes: list[str]


def sanitize_filename(raw: str | None) -> str:
    """Solo para mostrar/registrar: nunca se usa para construir rutas."""
    name = PurePath((raw or "archivo").replace("\\", "/")).name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:100]
    return name or "archivo"


def _fail(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


async def read_limited(upload: UploadFile, max_bytes: int) -> bytes:
    buffer = bytearray()
    while True:
        chunk = await upload.read(_CHUNK)
        if not chunk:
            break
        buffer.extend(chunk)
        if len(buffer) > max_bytes:
            raise _fail(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                f"El archivo supera el máximo permitido ({max_bytes} bytes)",
            )
    return bytes(buffer)


def _extension_of(filename: str | None) -> str:
    return PurePath((filename or "").replace("\\", "/")).suffix.lower()


def _detect_format(data: bytes) -> str | None:
    if data.startswith(PNG_SIGNATURE):
        return "png"
    if data.startswith(BMP_SIGNATURE):
        return "bmp"
    return None


async def validate_image_upload(
    upload: UploadFile,
    max_bytes: int,
    max_pixels: int,
) -> ValidatedImage:
    # 1. extensión
    ext = _extension_of(upload.filename)
    expected_fmt = ALLOWED_EXTENSIONS.get(ext)
    if expected_fmt is None:
        raise _fail(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Extensión no admitida. Solo se aceptan .png y .bmp",
        )

    # 2. tipo de contenido declarado
    declared = (upload.content_type or "").split(";")[0].strip().lower()
    if declared not in ALLOWED_CONTENT_TYPES[expected_fmt]:
        raise _fail(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "El tipo de contenido declarado no coincide con la extensión",
        )

    # 3. tamaño
    data = await read_limited(upload, max_bytes)
    if not data:
        raise _fail(status.HTTP_422_UNPROCESSABLE_ENTITY, "El archivo está vacío")

    # 4. firma real
    real_fmt = _detect_format(data)
    if real_fmt != expected_fmt:
        raise _fail(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "El contenido real del archivo no corresponde a su extensión",
        )

    # 5. decodificación completa
    previous_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_pixels
    notes: list[str] = []
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format is None or probe.format.lower() != real_fmt:
                raise _fail(
                    status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    "Formato interno no coincide con la firma",
                )
            width, height = probe.size
            if width * height > max_pixels:
                raise _fail(
                    status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    "La imagen excede el máximo de píxeles permitido",
                )
            probe.verify()

        with Image.open(io.BytesIO(data)) as img:
            img.load()
            mode = img.mode
            if mode in ("L", "RGB"):
                arr = np.asarray(img, dtype=np.uint8)
            elif mode == "RGBA":
                arr = np.asarray(img, dtype=np.uint8)[:, :, :3]
                notes.append("Canal alfa omitido del análisis")
            elif mode == "P":
                arr = np.asarray(img, dtype=np.uint8)  # índices de paleta
                notes.append("Imagen con paleta: se analizan los índices")
            else:
                arr = np.asarray(img.convert("RGB"), dtype=np.uint8)
                notes.append(f"Modo {mode} convertido a RGB para el análisis")
    except HTTPException:
        raise
    except Image.DecompressionBombError:
        raise _fail(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "La imagen excede el máximo de píxeles permitido",
        )
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        raise _fail(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "La imagen está corrupta o no se pudo decodificar",
        )
    finally:
        Image.MAX_IMAGE_PIXELS = previous_limit

    return ValidatedImage(
        data=data,
        sha256=hashlib.sha256(data).hexdigest(),
        fmt=real_fmt,
        content_type=declared,
        safe_filename=sanitize_filename(upload.filename),
        pixels=arr,
        notes=notes,
    )
