from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database.session import check_db_connection, get_db
from app.models.entities import Alert, DetectionResult, EndpointEvent, Incident, ModelMetadata
from app.monitoring.service import monitoring_service
from app.schemas.health import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    db_ok = check_db_connection(db)

    trained_model = (
        db.query(ModelMetadata)
        .filter(ModelMetadata.is_trained.is_(True))
        .first()
    ) if db_ok else None

    counts = (
        {
            "endpoint_events": db.query(EndpointEvent).count(),
            "detection_results": db.query(DetectionResult).count(),
            "alerts": db.query(Alert).count(),
            "incidents": db.query(Incident).count(),
            "models": db.query(ModelMetadata).count(),
        }
        if db_ok
        else {}
    )

    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        timestamp=datetime.now(timezone.utc),
        database="connected" if db_ok else "disconnected",
        monitoring_active=monitoring_service.is_active(),
        model_trained=trained_model is not None,
        containment_mode=settings.CONTAINMENT_MODE,
        record_counts=counts,
    )
