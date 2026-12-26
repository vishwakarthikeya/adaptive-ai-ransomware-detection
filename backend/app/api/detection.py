from typing import Optional
from fastapi import APIRouter, Body, Depends, Query
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.detection.service import detection_service
from app.schemas.detection import (
    DetectionAnalyzeRequest,
    DetectionAnalyzeResponse,
    DetectionResultItem,
    DetectionStatusResponse,
    ModelInfoResponse,
    ModelTrainRequest,
    ModelTrainResponse,
    PaginatedDetectionResultsResponse,
)

router = APIRouter(prefix="/detection", tags=["Detection"])


@router.get("/status", response_model=DetectionStatusResponse)
def get_detection_status(db: Session = Depends(get_db)) -> DetectionStatusResponse:
    return DetectionStatusResponse(**detection_service.get_status(db))


@router.post("/analyze", response_model=DetectionAnalyzeResponse)
def analyze_telemetry(
    payload: Optional[DetectionAnalyzeRequest] = Body(default=None),
    db: Session = Depends(get_db),
) -> DetectionAnalyzeResponse:
    req = payload or DetectionAnalyzeRequest()
    result = detection_service.analyze_window(
        db=db,
        endpoint_id=req.endpoint_id,
        window_seconds=req.window_seconds,
        min_events=req.min_events,
        force=req.force,
    )
    return DetectionAnalyzeResponse(**result)


@router.get("/results", response_model=PaginatedDetectionResultsResponse)
def get_detection_results(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> PaginatedDetectionResultsResponse:
    items, total = detection_service.list_results(db, skip=skip, limit=limit)
    return PaginatedDetectionResultsResponse(
        items=[DetectionResultItem(**item) for item in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/model", response_model=ModelInfoResponse)
def get_model_metadata(db: Session = Depends(get_db)) -> ModelInfoResponse:
    return ModelInfoResponse(**detection_service.get_model_info(db))


@router.post("/train", response_model=ModelTrainResponse)
def train_detection_model(
    payload: Optional[ModelTrainRequest] = Body(default=None),
    db: Session = Depends(get_db),
) -> ModelTrainResponse:
    req = payload or ModelTrainRequest()
    trained = detection_service.train_model(
        db=db,
        samples_per_scenario=req.samples_per_scenario,
        seed=req.seed,
    )
    info = ModelInfoResponse(**detection_service.get_model_info(db))
    return ModelTrainResponse(
        status="trained",
        model_info=info,
        dataset_info=trained["dataset_info"],
        metrics=trained["metrics"],
    )
