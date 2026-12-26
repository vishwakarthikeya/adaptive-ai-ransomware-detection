import json
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Dict, Optional, Tuple
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload
from app.core.config import settings
from app.models.entities import Alert, DetectionResult, EndpointEvent, Incident, ModelMetadata
from app.monitoring.service import monitoring_service
from app.schemas.telemetry import (
    ActiveModelInfo,
    AlertAcknowledgeRequest,
    DashboardSummaryResponse,
    EndpointEventCreate,
    SystemStatusResponse,
)
from app.utils.exceptions import AppException


def sanitize_file_path(raw_path: Optional[str]) -> Optional[str]:
    """Normalize and redact sensitive path prefixes while rejecting traversal."""
    if raw_path is None:
        return None
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    if ".." in cleaned.replace("\\", "/").split("/"):
        raise AppException("Invalid file_path: path traversal is not allowed.", status_code=422, code="INVALID_PATH")

    # Redact user home directory prefixes (Windows or POSIX) to avoid storing PII
    cleaned = re.sub(r"^[A-Za-z]:\\Users\\[^\\]+", "<USER_HOME>", cleaned)
    cleaned = re.sub(r"^/home/[^/]+", "<USER_HOME>", cleaned)
    cleaned = re.sub(r"^/Users/[^/]+", "<USER_HOME>", cleaned)
    return cleaned


def _serialize_json(data: Optional[Dict[str, Any]]) -> Optional[str]:
    if data is None:
        return None
    return json.dumps(data, ensure_ascii=False)


def deserialize_json(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return {"raw": raw}


def event_to_dict(event: EndpointEvent) -> Dict[str, Any]:
    return {
        "id": event.id,
        "endpoint_id": event.endpoint_id,
        "hostname": event.hostname,
        "event_type": event.event_type,
        "process_name": event.process_name,
        "process_id": event.process_id,
        "file_path": event.file_path,
        "file_extension": event.file_extension,
        "file_size_bytes": event.file_size_bytes,
        "entropy": event.entropy,
        "behavioural_features": deserialize_json(event.behavioural_features),
        "details": deserialize_json(event.details),
        "timestamp": event.timestamp,
    }


def create_endpoint_event(db: Session, payload: EndpointEventCreate) -> EndpointEvent:
    sanitized_path = sanitize_file_path(payload.file_path)
    extension = payload.file_extension
    if not extension and sanitized_path:
        suffix = PureWindowsPath(sanitized_path).suffix or PurePosixPath(sanitized_path).suffix
        extension = suffix[:32] if suffix else None

    event = EndpointEvent(
        endpoint_id=payload.endpoint_id,
        hostname=payload.hostname,
        event_type=payload.event_type,
        process_name=payload.process_name,
        process_id=payload.process_id,
        file_path=sanitized_path,
        file_extension=extension,
        file_size_bytes=payload.file_size_bytes,
        entropy=payload.entropy,
        behavioural_features=_serialize_json(payload.behavioural_features),
        details=_serialize_json(payload.details),
        timestamp=payload.timestamp or datetime.now(timezone.utc),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def list_endpoint_events(
    db: Session,
    skip: int = 0,
    limit: int = 50,
    event_type: Optional[str] = None,
    endpoint_id: Optional[str] = None,
) -> Tuple[list[EndpointEvent], int]:
    query = db.query(EndpointEvent)
    if event_type:
        query = query.filter(EndpointEvent.event_type == event_type)
    if endpoint_id:
        query = query.filter(EndpointEvent.endpoint_id == endpoint_id)
    total = query.count()
    items = query.order_by(EndpointEvent.timestamp.desc(), EndpointEvent.id.desc()).offset(skip).limit(limit).all()
    return items, total


def list_alerts(
    db: Session,
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
    severity: Optional[str] = None,
) -> Tuple[list[Alert], int]:
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity)
    total = query.count()
    items = query.order_by(Alert.created_at.desc(), Alert.id.desc()).offset(skip).limit(limit).all()
    return items, total


def acknowledge_alert(
    db: Session, alert_id: int, payload: Optional[AlertAcknowledgeRequest] = None
) -> Alert:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise AppException(f"Alert {alert_id} not found.", status_code=404, code="ALERT_NOT_FOUND")

    if alert.status == "open":
        alert.status = "acknowledged"
        alert.acknowledged_by = (payload.acknowledged_by if payload and payload.acknowledged_by else "analyst")
        alert.acknowledged_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(alert)
    return alert


def list_incidents(
    db: Session,
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
) -> Tuple[list[Incident], int]:
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    total = query.count()
    items = query.order_by(Incident.created_at.desc(), Incident.id.desc()).offset(skip).limit(limit).all()
    return items, total


def get_incident_by_id(db: Session, incident_id: int) -> Incident:
    incident = (
        db.query(Incident)
        .options(joinedload(Incident.alert))
        .filter(Incident.id == incident_id)
        .first()
    )
    if not incident:
        raise AppException(f"Incident {incident_id} not found.", status_code=404, code="INCIDENT_NOT_FOUND")
    return incident


def get_dashboard_summary(db: Session) -> DashboardSummaryResponse:
    total_events = db.query(EndpointEvent).count()
    total_alerts = db.query(Alert).count()
    open_alerts = db.query(Alert).filter(Alert.status == "open").count()
    open_incidents = db.query(Incident).filter(Incident.status != "resolved").count()
    resolved_incidents = db.query(Incident).filter(Incident.status == "resolved").count()
    latest_ts = db.query(func.max(EndpointEvent.timestamp)).scalar()

    trained_model = db.query(ModelMetadata).filter(ModelMetadata.is_trained.is_(True)).first()

    return DashboardSummaryResponse(
        total_monitored_events=total_events,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        open_incidents=open_incidents,
        resolved_incidents=resolved_incidents,
        latest_event_timestamp=latest_ts,
        monitoring_active=monitoring_service.is_active(),
        model_trained=trained_model is not None,
        containment_mode=settings.CONTAINMENT_MODE,
    )


def get_system_status(db: Session, db_ok: bool) -> SystemStatusResponse:
    trained_model = (
        db.query(ModelMetadata)
        .filter(ModelMetadata.is_trained.is_(True))
        .order_by(ModelMetadata.trained_at.desc(), ModelMetadata.id.desc())
        .first()
        if db_ok
        else None
    )

    active_model = (
        ActiveModelInfo(
            model_name=trained_model.model_name,
            version=trained_model.version,
            algorithm=trained_model.algorithm,
            accuracy=trained_model.accuracy,
            trained_at=trained_model.trained_at,
        )
        if trained_model
        else None
    )

    return SystemStatusResponse(
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        database="connected" if db_ok else "disconnected",
        monitoring_active=monitoring_service.is_active(),
        containment_active=False,
        containment_mode=settings.CONTAINMENT_MODE,
        model_trained=trained_model is not None,
        active_model=active_model,
        timestamp=datetime.now(timezone.utc),
    )
