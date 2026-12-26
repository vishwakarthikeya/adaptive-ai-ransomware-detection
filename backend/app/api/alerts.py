from typing import Optional
from fastapi import APIRouter, Body, Depends, Path, Query
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.schemas.telemetry import (
    AlertAcknowledgeRequest,
    AlertResponse,
    PaginatedAlertsResponse,
)
from app.services.telemetry_service import acknowledge_alert, list_alerts

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=PaginatedAlertsResponse)
def get_alerts(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    status: Optional[str] = Query(default=None, max_length=32),
    severity: Optional[str] = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
) -> PaginatedAlertsResponse:
    items, total = list_alerts(db, skip=skip, limit=limit, status=status, severity=severity)
    return PaginatedAlertsResponse(
        items=[AlertResponse.model_validate(item) for item in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post("/{alert_id}/acknowledge", response_model=AlertResponse)
def acknowledge_alert_endpoint(
    alert_id: int = Path(..., ge=1),
    payload: Optional[AlertAcknowledgeRequest] = Body(default=None),
    db: Session = Depends(get_db),
) -> AlertResponse:
    alert = acknowledge_alert(db, alert_id=alert_id, payload=payload)
    return AlertResponse.model_validate(alert)
