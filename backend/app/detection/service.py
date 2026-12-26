import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import pandas as pd
from sqlalchemy.orm import Session
from app.core.config import PROJECT_ROOT, settings
from app.database.session import SessionLocal
from app.detection.features import FEATURE_NAMES, extract_window_features
from app.detection.model import (
    ALGORITHM_NAME,
    DATASET_TYPE,
    MODEL_NAME,
    MODEL_VERSION,
    get_model_artifact_path,
    load_model_bundle,
    train_and_save_model,
)
from app.models.entities import Alert, DetectionResult, EndpointEvent, ModelMetadata
from app.utils.logger import logger


def evaluate_behavioural_rules(features: Dict[str, float]) -> Tuple[float, List[str], List[Dict[str, Any]]]:
    """Evaluate transparent behavioural rules and return (rule_score, reasons, contributions)."""
    contributions: List[Dict[str, Any]] = []
    reasons: List[str] = []
    score = 0.0

    if features.get("modify_count", 0.0) >= 6.0 and features.get("events_per_second", 0.0) >= 1.8:
        score += 0.25
        msg = "Unusually high modification frequency"
        reasons.append(msg)
        contributions.append({"rule": "high_modify_frequency", "weight": 0.25, "reason": msg})

    if features.get("burst_frequency", 0.0) >= 4.0:
        score += 0.25
        msg = "High event burst rate within short interval"
        reasons.append(msg)
        contributions.append({"rule": "high_burst_rate", "weight": 0.25, "reason": msg})

    if features.get("rename_to_modify_ratio", 0.0) >= 0.4 or features.get("rename_count", 0.0) >= 3.0:
        score += 0.25
        msg = "Unusual rename activity"
        reasons.append(msg)
        contributions.append({"rule": "unusual_rename_activity", "weight": 0.25, "reason": msg})

    if features.get("unique_extensions", 0.0) >= 3.0:
        score += 0.15
        msg = "Multiple file extensions affected"
        reasons.append(msg)
        contributions.append({"rule": "multiple_extensions", "weight": 0.15, "reason": msg})

    if features.get("repeated_modify_ratio", 0.0) >= 2.5 and features.get("modify_count", 0.0) >= 5.0:
        score += 0.15
        msg = "Repeated modifications targeting same files"
        reasons.append(msg)
        contributions.append({"rule": "repeated_file_modifications", "weight": 0.15, "reason": msg})

    if features.get("avg_entropy", 0.0) >= 6.5:
        score += 0.15
        msg = "Elevated file entropy reported"
        reasons.append(msg)
        contributions.append({"rule": "elevated_entropy", "weight": 0.15, "reason": msg})

    return min(round(score, 4), 1.0), reasons, contributions


class DetectionService:
    """Coordinates feature extraction, ML scoring, rule explainability, and persistence."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._model_bundle: Optional[Dict[str, Any]] = None
        self._bg_running = False
        self._last_analysis_at: Optional[datetime] = None

    def _ensure_model_loaded(self, artifact_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self._model_bundle is None:
                self._model_bundle = load_model_bundle(artifact_path)
            return self._model_bundle

    def train_model(
        self,
        db: Session,
        samples_per_scenario: int = 60,
        seed: int = 42,
        artifact_path: Optional[Path] = None,
    ) -> Dict[str, Any]:
        result = train_and_save_model(
            artifact_path=artifact_path,
            samples_per_scenario=samples_per_scenario,
            seed=seed,
        )
        with self._lock:
            self._model_bundle = result

        rel_artifact = result["artifact_path"]
        try:
            rel_artifact_str = Path(rel_artifact).resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
        except Exception:
            rel_artifact_str = Path(rel_artifact).name

        metrics = result["metrics"]
        meta = ModelMetadata(
            model_name=result["model_name"],
            version=result["version"],
            algorithm=f"{result['algorithm']} ({result['dataset_type']})",
            is_trained=True,
            accuracy=metrics["accuracy"],
            precision=metrics["precision"],
            recall=metrics["recall"],
            f1_score=metrics["f1_score"],
            training_samples=result["training_samples"],
            trained_at=result["trained_at"],
            artifact_path=rel_artifact_str,
        )
        db.add(meta)
        db.commit()
        db.refresh(meta)

        logger.info(
            "Trained %s v%s on %s (%d samples, accuracy=%.4f)",
            meta.model_name,
            meta.version,
            DATASET_TYPE,
            meta.training_samples,
            meta.accuracy,
        )
        return {
            "metadata": meta,
            "dataset_info": result["dataset_info"],
            "metrics": metrics,
        }

    def get_model_info(self, db: Session) -> Dict[str, Any]:
        meta = (
            db.query(ModelMetadata)
            .filter(ModelMetadata.is_trained.is_(True))
            .order_by(ModelMetadata.trained_at.desc(), ModelMetadata.id.desc())
            .first()
        )
        bundle = self._ensure_model_loaded()
        return {
            "model_trained": meta is not None,
            "model_loaded": bundle is not None,
            "model_name": meta.model_name if meta else MODEL_NAME,
            "version": meta.version if meta else MODEL_VERSION,
            "algorithm": meta.algorithm if meta else ALGORITHM_NAME,
            "dataset_type": DATASET_TYPE,
            "training_samples": meta.training_samples if meta else None,
            "accuracy": meta.accuracy if meta else None,
            "precision": meta.precision if meta else None,
            "recall": meta.recall if meta else None,
            "f1_score": meta.f1_score if meta else None,
            "trained_at": meta.trained_at if meta else None,
            "artifact_path": meta.artifact_path if meta else None,
            "synthetic_disclaimer": "Initial baseline trained on synthetic behavioural scenarios; not real-world ransomware validation.",
        }

    def get_status(self, db: Session) -> Dict[str, Any]:
        model_info = self.get_model_info(db)
        total_detections = db.query(DetectionResult).count()
        latest_detection = (
            db.query(DetectionResult)
            .order_by(DetectionResult.created_at.desc(), DetectionResult.id.desc())
            .first()
        )
        return {
            "auto_analyze_enabled": settings.AUTO_ANALYZE_ENABLED,
            "window_seconds": settings.DETECTION_WINDOW_SECONDS,
            "min_events": settings.DETECTION_MIN_EVENTS,
            "model_trained": model_info["model_trained"],
            "model_loaded": model_info["model_loaded"],
            "total_detections": total_detections,
            "latest_classification": latest_detection.classification if latest_detection else None,
            "latest_detection_at": latest_detection.created_at if latest_detection else None,
        }

    def _find_existing_by_signature(self, db: Session, signature: str) -> Optional[DetectionResult]:
        recent = (
            db.query(DetectionResult)
            .order_by(DetectionResult.id.desc())
            .limit(50)
            .all()
        )
        for row in recent:
            if not row.features:
                continue
            try:
                parsed = json.loads(row.features)
                if parsed.get("window_signature") == signature:
                    return row
            except json.JSONDecodeError:
                continue
        return None

    def analyze_window(
        self,
        db: Session,
        endpoint_id: Optional[str] = None,
        window_seconds: Optional[int] = None,
        min_events: Optional[int] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        win_sec = window_seconds or settings.DETECTION_WINDOW_SECONDS
        min_ev = min_events or settings.DETECTION_MIN_EVENTS
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=win_sec)

        query = db.query(EndpointEvent).filter(EndpointEvent.timestamp >= cutoff)
        if endpoint_id:
            query = query.filter(EndpointEvent.endpoint_id == endpoint_id)
        events = query.order_by(EndpointEvent.timestamp.asc(), EndpointEvent.id.asc()).all()

        ep_key = endpoint_id or "all"
        extracted = extract_window_features(
            events, window_seconds=win_sec, min_events=min_ev, endpoint_id=ep_key
        )
        signature = extracted["window_signature"]
        features = extracted["features"]

        if not extracted["sufficient_data"]:
            return {
                "detection_id": None,
                "classification": "Insufficient Data",
                "risk_score": 0.0,
                "confidence": 0.0,
                "ml_probability": None,
                "rule_score": 0.0,
                "reasons": [
                    f"Insufficient telemetry events in {win_sec}s window ({len(extracted['event_ids'])}/{min_ev} required)."
                ],
                "rule_contributions": [],
                "extracted_features": features,
                "event_count": len(extracted["event_ids"]),
                "window_signature": signature,
                "deduplicated": False,
                "alert_created": False,
                "created_at": datetime.now(timezone.utc),
            }

        if not force:
            existing = self._find_existing_by_signature(db, signature)
            if existing is not None:
                parsed = json.loads(existing.features)
                return {
                    "detection_id": existing.id,
                    "classification": existing.classification,
                    "risk_score": existing.risk_score,
                    "confidence": existing.confidence,
                    "ml_probability": parsed.get("ml_probability"),
                    "rule_score": parsed.get("rule_score", 0.0),
                    "reasons": parsed.get("reasons", []),
                    "rule_contributions": parsed.get("rule_contributions", []),
                    "extracted_features": parsed.get("extracted_features", features),
                    "event_count": len(extracted["event_ids"]),
                    "window_signature": signature,
                    "deduplicated": True,
                    "alert_created": False,
                    "created_at": existing.created_at,
                }

        rule_score, reasons, contributions = evaluate_behavioural_rules(features)
        bundle = self._ensure_model_loaded()

        ml_probability: Optional[float] = None
        used_model_name: Optional[str] = None
        used_model_version: Optional[str] = None

        if bundle is not None and bundle.get("model") is not None:
            df_vec = pd.DataFrame([[features[k] for k in FEATURE_NAMES]], columns=FEATURE_NAMES)
            probs = bundle["model"].predict_proba(df_vec)[0]
            ml_probability = round(float(probs[1]), 4)
            used_model_name = bundle.get("model_name", MODEL_NAME)
            used_model_version = bundle.get("version", MODEL_VERSION)
            risk_score = round(0.6 * ml_probability + 0.4 * rule_score, 4)
            confidence = round(max(ml_probability, 1.0 - ml_probability), 4)
        else:
            risk_score = rule_score
            confidence = 0.5
            reasons.append("ML model not trained; assessment based on behavioural rules only.")

        if risk_score >= 0.75 and len(contributions) >= 2:
            classification = "High Risk"
        elif risk_score >= 0.45 and (
            len(contributions) >= 2 or (ml_probability is not None and ml_probability >= 0.7)
        ):
            classification = "Suspicious"
        else:
            classification = "Benign"
            if not reasons:
                reasons.append("Behavioural activity within normal baseline thresholds.")

        latest_event = events[-1]
        details_payload = {
            "window_signature": signature,
            "window_seconds": win_sec,
            "event_ids": extracted["event_ids"],
            "ml_probability": ml_probability,
            "rule_score": rule_score,
            "reasons": reasons,
            "rule_contributions": contributions,
            "extracted_features": features,
        }

        detection = DetectionResult(
            event_id=latest_event.id,
            classification=classification,
            risk_score=risk_score,
            confidence=confidence,
            model_name=used_model_name,
            model_version=used_model_version,
            features=json.dumps(details_payload),
        )
        db.add(detection)
        db.commit()
        db.refresh(detection)

        alert_created = False
        if classification in ("Suspicious", "High Risk"):
            severity = "critical" if classification == "High Risk" else "high"
            alert = Alert(
                detection_id=detection.id,
                endpoint_id=latest_event.endpoint_id,
                severity=severity,
                title=f"{classification} Behavioural Window Detected",
                message="; ".join(reasons[:3]),
                status="open",
            )
            db.add(alert)
            db.commit()
            alert_created = True

        self._last_analysis_at = detection.created_at
        return {
            "detection_id": detection.id,
            "classification": classification,
            "risk_score": risk_score,
            "confidence": confidence,
            "ml_probability": ml_probability,
            "rule_score": rule_score,
            "reasons": reasons,
            "rule_contributions": contributions,
            "extracted_features": features,
            "event_count": len(extracted["event_ids"]),
            "window_signature": signature,
            "deduplicated": False,
            "alert_created": alert_created,
            "created_at": detection.created_at,
        }

    def list_results(self, db: Session, skip: int = 0, limit: int = 50) -> Tuple[List[Dict[str, Any]], int]:
        query = db.query(DetectionResult)
        total = query.count()
        rows = (
            query.order_by(DetectionResult.created_at.desc(), DetectionResult.id.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )
        items = []
        for row in rows:
            parsed = json.loads(row.features) if row.features else {}
            items.append({
                "id": row.id,
                "event_id": row.event_id,
                "classification": row.classification,
                "risk_score": row.risk_score,
                "confidence": row.confidence,
                "model_name": row.model_name,
                "model_version": row.model_version,
                "ml_probability": parsed.get("ml_probability"),
                "rule_score": parsed.get("rule_score"),
                "reasons": parsed.get("reasons", []),
                "extracted_features": parsed.get("extracted_features"),
                "created_at": row.created_at,
            })
        return items, total

    def schedule_background_analysis(self, endpoint_id: Optional[str] = None) -> None:
        if not settings.AUTO_ANALYZE_ENABLED:
            return
        with self._lock:
            if self._bg_running:
                return
            self._bg_running = True

        def _worker() -> None:
            db = SessionLocal()
            try:
                self.analyze_window(db, endpoint_id=endpoint_id)
            except Exception as exc:
                logger.warning("Background detection analysis failed: %s", exc)
            finally:
                db.close()
                with self._lock:
                    self._bg_running = False

        threading.Thread(target=_worker, daemon=True, name="detection-auto-analyze").start()


detection_service = DetectionService()
