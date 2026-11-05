import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, Integer, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class Analysis(Base):
    """Registro verificable de cada análisis esteganográfico."""

    __tablename__ = "analyses"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    # Identificador del solicitante entregado por AUTH (no se confía en
    # el cliente). No es clave foránea: la tabla de usuarios es de AUTH.
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)

    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)

    technique: Mapped[str] = mapped_column(String(100), nullable=False)
    indicators: Mapped[dict] = mapped_column(JSON, nullable=False)

    status: Mapped[str] = mapped_column(String(20), nullable=False)
    action: Mapped[str] = mapped_column(String(20), nullable=False)
    limitations: Mapped[str] = mapped_column(String(500), nullable=False)

    # Ruta interna del archivo retenido (solo cuarentena); jamás se expone
    quarantine_path: Mapped[str | None] = mapped_column(String(300), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
