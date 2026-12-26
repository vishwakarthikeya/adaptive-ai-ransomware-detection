from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DetectionAnalyzeRequest(BaseModel):
    endpoint_id: Optional[str] = Field(default=None, max_length=128)
    window_seconds: int = Field(default=30, ge=1, le=3600)
    min_events: int = Field(default=3, ge=1, le=100)
    force: bool = False


class DetectionAnalyzeResponse(BaseModel):
    detection_id: Optional[int] = None
    classification: str
    risk_score: float
    confidence: float
    ml_probability: Optional[float] = None
    rule_score: float
    reasons: List[str]
    rule_contributions: List[Dict[str, Any]]
    extracted_features: Dict[str, float]
    event_count: int
    window_signature: str
    deduplicated: bool
    alert_created: bool
    created_at: datetime


class DetectionResultItem(BaseModel):
    id: int
    event_id: int
    classification: str
    risk_score: float
    confidence: float
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    ml_probability: Optional[float] = None
    rule_score: Optional[float] = None
    reasons: List[str] = []
    extracted_features: Optional[Dict[str, float]] = None
    created_at: datetime


class PaginatedDetectionResultsResponse(BaseModel):
    items: List[DetectionResultItem]
    total: int
    skip: int
    limit: int


class DetectionStatusResponse(BaseModel):
    auto_analyze_enabled: bool
    window_seconds: int
    min_events: int
    model_trained: bool
    model_loaded: bool
    total_detections: int
    latest_classification: Optional[str] = None
    latest_detection_at: Optional[datetime] = None


class ModelTrainRequest(BaseModel):
    samples_per_scenario: int = Field(default=60, ge=20, le=500)
    seed: int = Field(default=42, ge=0, le=100000)


class ModelInfoResponse(BaseModel):
    model_trained: bool
    model_loaded: bool
    model_name: str
    version: str
    algorithm: str
    dataset_type: str
    training_samples: Optional[int] = None
    accuracy: Optional[float] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    trained_at: Optional[datetime] = None
    artifact_path: Optional[str] = None
    synthetic_disclaimer: str


class ModelTrainResponse(BaseModel):
    status: str
    model_info: ModelInfoResponse
    dataset_info: Dict[str, Any]
    metrics: Dict[str, float]
