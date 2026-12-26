from typing import Optional
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.schemas.telemetry import (
    EndpointEventCreate,
    EndpointEventResponse,
    PaginatedEventsResponse,
)
from app.services.telemetry_service import (
    create_endpoint_event,
    event_to_dict,
    list_endpoint_events,
)

router = APIRouter(prefix="/events", tags=["Events"])


@router.get("", response_model=PaginatedEventsResponse)
def get_events(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    event_type: Optional[str] = Query(default=None, max_length=64),
    endpoint_id: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
) -> PaginatedEventsResponse:
    items, total = list_endpoint_events(
        db, skip=skip, limit=limit, event_type=event_type, endpoint_id=endpoint_id
    )
    return PaginatedEventsResponse(
        items=[EndpointEventResponse(**event_to_dict(item)) for item in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post("", response_model=EndpointEventResponse, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: EndpointEventCreate,
    db: Session = Depends(get_db),
) -> EndpointEventResponse:
    event = create_endpoint_event(db, payload)
    return EndpointEventResponse(**event_to_dict(event))
