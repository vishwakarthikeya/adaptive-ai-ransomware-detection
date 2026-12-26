from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class EndpointEventCreate(BaseModel):
    endpoint_id: str = Field(default="local-endpoint", min_length=1, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=255)
    event_type: str = Field(..., min_length=1, max_length=64)
    process_name: Optional[str] = Field(default=None, max_length=255)
    process_id: Optional[int] = Field(default=None, ge=0)
    file_path: Optional[str] = Field(default=None, max_length=1024)
    file_extension: Optional[str] = Field(default=None, max_length=32)
    file_size_bytes: Optional[int] = Field(default=None, ge=0)
    entropy: Optional[float] = Field(default=None, ge=0.0, le=8.0)
    behavioural_features: Optional[Dict[str, Any]] = None
    details: Optional[Dict[str, Any]] = None
    timestamp: Optional[datetime] = None


class EndpointEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    endpoint_id: str
    hostname: Optional[str] = None
    event_type: str
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    file_path: Optional[str] = None
    file_extension: Optional[str] = None
    file_size_bytes: Optional[int] = None
    entropy: Optional[float] = None
    behavioural_features: Optional[Dict[str, Any]] = None
    details: Optional[Dict[str, Any]] = None
    timestamp: datetime


class PaginatedEventsResponse(BaseModel):
    items: List[EndpointEventResponse]
    total: int
    skip: int
    limit: int


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    detection_id: int
    endpoint_id: str
    severity: Literal["low", "medium", "high", "critical"] | str
    title: str
    message: str
    status: str
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[datetime] = None
    created_at: datetime


class PaginatedAlertsResponse(BaseModel):
    items: List[AlertResponse]
    total: int
    skip: int
    limit: int


class AlertAcknowledgeRequest(BaseModel):
    acknowledged_by: Optional[str] = Field(default="analyst", max_length=128)


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    endpoint_id: str
    title: str
    severity: str
    action_taken: str
    containment_mode: str
    status: str
    notes: Optional[str] = None
    created_at: datetime
    resolved_at: Optional[datetime] = None


class IncidentDetailResponse(IncidentResponse):
    alert: Optional[AlertResponse] = None


class PaginatedIncidentsResponse(BaseModel):
    items: List[IncidentResponse]
    total: int
    skip: int
    limit: int


class DashboardSummaryResponse(BaseModel):
    total_monitored_events: int
    total_alerts: int
    open_alerts: int
    open_incidents: int
    resolved_incidents: int
    latest_event_timestamp: Optional[datetime] = None
    monitoring_active: bool
    model_trained: bool
    containment_mode: str


class ActiveModelInfo(BaseModel):
    model_name: str
    version: str
    algorithm: str
    accuracy: Optional[float] = None
    trained_at: Optional[datetime] = None


class SystemStatusResponse(BaseModel):
    app_name: str
    version: str
    environment: str
    database: str
    monitoring_active: bool
    containment_active: bool
    containment_mode: str
    model_trained: bool
    active_model: Optional[ActiveModelInfo] = None
    timestamp: datetime
