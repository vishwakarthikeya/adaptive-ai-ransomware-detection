from fastapi import APIRouter, Body
from typing import Optional
from app.monitoring.service import monitoring_service
from app.schemas.monitoring import MonitoringStartRequest, MonitoringStatusResponse

router = APIRouter(prefix="/monitoring", tags=["Monitoring"])


@router.get("/status", response_model=MonitoringStatusResponse)
def get_monitoring_status() -> MonitoringStatusResponse:
    return MonitoringStatusResponse(**monitoring_service.get_status())


@router.post("/start", response_model=MonitoringStatusResponse)
def start_monitoring(
    payload: Optional[MonitoringStartRequest] = Body(default=None),
) -> MonitoringStatusResponse:
    watch_dir = payload.watch_dir if payload else None
    return MonitoringStatusResponse(**monitoring_service.start(watch_dir=watch_dir))


@router.post("/stop", response_model=MonitoringStatusResponse)
def stop_monitoring() -> MonitoringStatusResponse:
    return MonitoringStatusResponse(**monitoring_service.stop())
