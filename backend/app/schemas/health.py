from datetime import datetime
from typing import Dict
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    timestamp: datetime
    database: str
    monitoring_active: bool
    model_trained: bool
    containment_mode: str
    record_counts: Dict[str, int]
