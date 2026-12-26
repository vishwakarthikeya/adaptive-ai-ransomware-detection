from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EndpointEvent(Base):
    __tablename__ = "endpoint_events"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(String(128), default="local-endpoint", nullable=False, index=True)
    hostname = Column(String(255), nullable=True)
    event_type = Column(String(64), nullable=False, index=True)
    process_name = Column(String(255), nullable=True)
    process_id = Column(Integer, nullable=True)
    file_path = Column(String(1024), nullable=True)
    file_extension = Column(String(32), nullable=True)
    file_size_bytes = Column(Integer, nullable=True)
    entropy = Column(Float, nullable=True)
    behavioural_features = Column(Text, nullable=True)
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    detections = relationship("DetectionResult", back_populates="event", cascade="all, delete-orphan")


class DetectionResult(Base):
    __tablename__ = "detection_results"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("endpoint_events.id", ondelete="CASCADE"), nullable=False, index=True)
    classification = Column(String(64), nullable=False, index=True)
    risk_score = Column(Float, nullable=False)
    confidence = Column(Float, nullable=False)
    model_name = Column(String(128), nullable=True)
    model_version = Column(String(64), nullable=True)
    features = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    event = relationship("EndpointEvent", back_populates="detections")
    alerts = relationship("Alert", back_populates="detection", cascade="all, delete-orphan")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    detection_id = Column(Integer, ForeignKey("detection_results.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint_id = Column(String(128), default="local-endpoint", nullable=False, index=True)
    severity = Column(String(32), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String(32), default="open", nullable=False, index=True)
    acknowledged_by = Column(String(128), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    detection = relationship("DetectionResult", back_populates="alerts")
    incidents = relationship("Incident", back_populates="alert", cascade="all, delete-orphan")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint_id = Column(String(128), default="local-endpoint", nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), default="medium", nullable=False)
    action_taken = Column(String(128), nullable=False)
    containment_mode = Column(String(32), nullable=False)
    status = Column(String(32), default="open", nullable=False, index=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    alert = relationship("Alert", back_populates="incidents")


class ModelMetadata(Base):
    __tablename__ = "model_metadata"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(128), nullable=False)
    version = Column(String(64), nullable=False)
    algorithm = Column(String(128), nullable=False)
    is_trained = Column(Boolean, default=False, nullable=False)
    accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    training_samples = Column(Integer, nullable=True)
    trained_at = Column(DateTime(timezone=True), nullable=True)
    artifact_path = Column(String(1024), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
