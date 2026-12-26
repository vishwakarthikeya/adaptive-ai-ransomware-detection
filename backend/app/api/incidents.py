from typing import Optional
from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.schemas.telemetry import (
    IncidentDetailResponse,
    IncidentResponse,
    PaginatedIncidentsResponse,
)
from app.services.telemetry_service import get_incident_by_id, list_incidents

router = APIRouter(prefix="/incidents", tags=["Incidents"])


@router.get("", response_model=PaginatedIncidentsResponse)
def get_incidents(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    status: Optional[str] = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
) -> PaginatedIncidentsResponse:
    items, total = list_incidents(db, skip=skip, limit=limit, status=status)
    return PaginatedIncidentsResponse(
        items=[IncidentResponse.model_validate(item) for item in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(
    incident_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    incident = get_incident_by_id(db, incident_id=incident_id)
    return IncidentDetailResponse.model_validate(incident)
