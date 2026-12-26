from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database.session import check_db_connection, get_db
from app.schemas.telemetry import SystemStatusResponse
from app.services.telemetry_service import get_system_status

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/status", response_model=SystemStatusResponse)
def system_status(db: Session = Depends(get_db)) -> SystemStatusResponse:
    db_ok = check_db_connection(db)
    return get_system_status(db, db_ok=db_ok)
