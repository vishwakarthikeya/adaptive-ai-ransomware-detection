from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class MonitoringStartRequest(BaseModel):
    watch_dir: Optional[str] = Field(default=None, max_length=512)


class MonitoringStatusResponse(BaseModel):
    monitoring_active: bool
    watch_dir: Optional[str] = None
    started_at: Optional[datetime] = None
    events_captured: int = 0
    events_submitted: int = 0
    events_failed: int = 0
    last_event_at: Optional[datetime] = None
    last_error: Optional[str] = None
