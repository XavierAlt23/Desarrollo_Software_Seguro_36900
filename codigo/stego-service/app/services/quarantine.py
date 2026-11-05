"""
Retención de la cuarentena: los archivos retenidos se eliminan pasado
QUARANTINE_RETENTION_DAYS. El registro del análisis (con su SHA-256) se
conserva como evidencia; solo se borra el archivo y se anula la ruta.
"""

import logging
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.analysis import Analysis

audit = logging.getLogger("stego.audit")


def _safe_path(relative: str) -> str | None:
    """Resuelve la ruta y descarta cualquier cosa fuera del almacén."""
    base = os.path.realpath(settings.STORAGE_DIR)
    candidate = os.path.realpath(os.path.join(base, relative))
    if os.path.commonpath([base, candidate]) != base:
        return None
    return candidate


def purge_expired(db: Session, now: datetime | None = None) -> int:
    """Devuelve cuántos archivos de cuarentena se eliminaron."""
    now = now or datetime.now(timezone.utc)
    limit = now - timedelta(days=settings.QUARANTINE_RETENTION_DAYS)
    # SQLite devuelve fechas sin zona horaria; se comparan en UTC naive.
    limit_naive = limit.replace(tzinfo=None)

    rows = db.scalars(
        select(Analysis).where(Analysis.quarantine_path.is_not(None))
    ).all()

    removed = 0
    for row in rows:
        created = row.created_at
        created_naive = created.replace(tzinfo=None) if created.tzinfo else created
        if created_naive >= limit_naive:
            continue

        path = _safe_path(row.quarantine_path)
        if path is None:
            audit.error(
                "event=quarantine_purge_skipped reason=path_outside_storage analysis_id=%s",
                row.id,
            )
            continue

        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        except OSError:
            audit.error("event=quarantine_purge_failed analysis_id=%s", row.id)
            continue

        row.quarantine_path = None
        removed += 1
        audit.info(
            "event=quarantine_purged analysis_id=%s sha256=%s",
            row.id,
            row.sha256,
        )

    if removed:
        db.commit()
    return removed
