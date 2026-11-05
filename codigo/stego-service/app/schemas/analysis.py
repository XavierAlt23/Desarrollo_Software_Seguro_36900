from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AnalysisRead(BaseModel):
    """Respuesta pública. No incluye la ruta interna de cuarentena."""

    analysis_id: UUID
    user_id: UUID
    filename: str
    sha256: str
    technique: str
    status: str
    indicators: dict
    action: str
    limitations: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
