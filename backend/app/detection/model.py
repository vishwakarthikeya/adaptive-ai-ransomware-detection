from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from app.core.config import PROJECT_ROOT, settings
from app.detection.features import FEATURE_NAMES

MODEL_NAME = "rf-behavioural-baseline"
MODEL_VERSION = "0.1.0"
ALGORITHM_NAME = "RandomForestClassifier"
DATASET_TYPE = "synthetic_behavioural_v1"
ARTIFACT_FILENAME = "rf_behavioural_v1.joblib"


def get_model_artifact_path() -> Path:
    models_dir = Path(settings.MODELS_DIR)
    if not models_dir.is_absolute():
        models_dir = (PROJECT_ROOT / models_dir).resolve()
    models_dir.mkdir(parents=True, exist_ok=True)
    return models_dir / ARTIFACT_FILENAME


def generate_synthetic_dataset(
    samples_per_scenario: int = 60,
    seed: int = 42,
) -> Tuple[pd.DataFrame, np.ndarray, Dict[str, Any]]:
    """Generate clearly labelled synthetic behavioural telemetry scenarios.

    Note: Synthetic data is for proof-of-concept pipeline verification only
    and does not represent real-world ransomware validation.
    """
    rng = np.random.default_rng(seed)
    rows = []
    labels = []

    # 1. Benign low-frequency file activity (label=0)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(1, 4))
        rows.append({
            "total_events": float(rng.integers(3, 6)),
            "create_count": float(rng.integers(0, 2)),
            "modify_count": float(mod),
            "rename_count": 0.0,
            "delete_count": 0.0,
            "unique_files": float(rng.integers(1, 4)),
            "unique_extensions": 1.0,
            "events_per_second": float(rng.uniform(0.1, 0.5)),
            "burst_frequency": float(rng.integers(1, 3)),
            "rename_to_modify_ratio": 0.0,
            "delete_to_modify_ratio": 0.0,
            "repeated_modify_ratio": float(rng.uniform(0.5, 1.5)),
            "avg_file_size_bytes": float(rng.uniform(256, 8192)),
            "max_file_size_delta": float(rng.uniform(0, 512)),
            "avg_entropy": float(rng.uniform(2.5, 4.8)),
        })
        labels.append(0)

    # 2. Normal development activity (label=0)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(3, 9))
        ren = int(rng.integers(0, 2))
        rows.append({
            "total_events": float(mod + ren + rng.integers(1, 4)),
            "create_count": float(rng.integers(1, 4)),
            "modify_count": float(mod),
            "rename_count": float(ren),
            "delete_count": float(rng.integers(0, 2)),
            "unique_files": float(rng.integers(2, 7)),
            "unique_extensions": float(rng.integers(1, 3)),
            "events_per_second": float(rng.uniform(0.2, 1.0)),
            "burst_frequency": float(rng.integers(1, 4)),
            "rename_to_modify_ratio": round(ren / max(mod, 1), 4),
            "delete_to_modify_ratio": float(rng.uniform(0.0, 0.25)),
            "repeated_modify_ratio": float(rng.uniform(1.0, 2.0)),
            "avg_file_size_bytes": float(rng.uniform(512, 32768)),
            "max_file_size_delta": float(rng.uniform(64, 2048)),
            "avg_entropy": float(rng.uniform(3.0, 5.2)),
        })
        labels.append(0)

    # 3. Bulk legitimate file modifications (label=0)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(6, 15))
        uf = int(rng.integers(5, 14))
        rows.append({
            "total_events": float(mod + rng.integers(2, 6)),
            "create_count": float(rng.integers(2, 6)),
            "modify_count": float(mod),
            "rename_count": 0.0,
            "delete_count": 0.0,
            "unique_files": float(uf),
            "unique_extensions": float(rng.integers(1, 3)),
            "events_per_second": float(rng.uniform(0.5, 1.8)),
            "burst_frequency": float(rng.integers(2, 5)),
            "rename_to_modify_ratio": 0.0,
            "delete_to_modify_ratio": 0.0,
            "repeated_modify_ratio": round(mod / max(uf, 1), 4),
            "avg_file_size_bytes": float(rng.uniform(1024, 65536)),
            "max_file_size_delta": float(rng.uniform(128, 4096)),
            "avg_entropy": float(rng.uniform(3.5, 5.5)),
        })
        labels.append(0)

    # 4. Suspicious rapid file modification patterns (label=1)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(10, 25))
        uf = int(rng.integers(2, 6))
        rows.append({
            "total_events": float(mod + rng.integers(2, 6)),
            "create_count": float(rng.integers(1, 4)),
            "modify_count": float(mod),
            "rename_count": float(rng.integers(1, 4)),
            "delete_count": float(rng.integers(0, 3)),
            "unique_files": float(uf),
            "unique_extensions": float(rng.integers(2, 5)),
            "events_per_second": float(rng.uniform(2.5, 8.0)),
            "burst_frequency": float(rng.integers(5, 14)),
            "rename_to_modify_ratio": float(rng.uniform(0.1, 0.35)),
            "delete_to_modify_ratio": float(rng.uniform(0.0, 0.25)),
            "repeated_modify_ratio": round(mod / max(uf, 1), 4),
            "avg_file_size_bytes": float(rng.uniform(512, 16384)),
            "max_file_size_delta": float(rng.uniform(256, 8192)),
            "avg_entropy": float(rng.uniform(5.8, 7.9)),
        })
        labels.append(1)

    # 5. Suspicious rename-heavy activity (label=1)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(4, 12))
        ren = int(rng.integers(5, 15))
        rows.append({
            "total_events": float(mod + ren + rng.integers(1, 5)),
            "create_count": float(rng.integers(1, 4)),
            "modify_count": float(mod),
            "rename_count": float(ren),
            "delete_count": float(rng.integers(0, 4)),
            "unique_files": float(rng.integers(3, 10)),
            "unique_extensions": float(rng.integers(2, 6)),
            "events_per_second": float(rng.uniform(2.0, 7.0)),
            "burst_frequency": float(rng.integers(4, 12)),
            "rename_to_modify_ratio": round(ren / max(mod, 1), 4),
            "delete_to_modify_ratio": float(rng.uniform(0.0, 0.4)),
            "repeated_modify_ratio": float(rng.uniform(1.2, 3.5)),
            "avg_file_size_bytes": float(rng.uniform(256, 16384)),
            "max_file_size_delta": float(rng.uniform(64, 4096)),
            "avg_entropy": float(rng.uniform(5.5, 7.8)),
        })
        labels.append(1)

    # 6. Suspicious high-frequency multi-file activity (label=1)
    for _ in range(samples_per_scenario):
        mod = int(rng.integers(12, 30))
        ren = int(rng.integers(4, 12))
        dels = int(rng.integers(2, 8))
        rows.append({
            "total_events": float(mod + ren + dels + rng.integers(2, 6)),
            "create_count": float(rng.integers(2, 6)),
            "modify_count": float(mod),
            "rename_count": float(ren),
            "delete_count": float(dels),
            "unique_files": float(rng.integers(6, 18)),
            "unique_extensions": float(rng.integers(3, 7)),
            "events_per_second": float(rng.uniform(3.5, 12.0)),
            "burst_frequency": float(rng.integers(6, 18)),
            "rename_to_modify_ratio": round(ren / max(mod, 1), 4),
            "delete_to_modify_ratio": round(dels / max(mod, 1), 4),
            "repeated_modify_ratio": float(rng.uniform(1.5, 4.0)),
            "avg_file_size_bytes": float(rng.uniform(512, 32768)),
            "max_file_size_delta": float(rng.uniform(512, 16384)),
            "avg_entropy": float(rng.uniform(6.0, 8.0)),
        })
        labels.append(1)

    df = pd.DataFrame(rows, columns=FEATURE_NAMES)
    y = np.array(labels, dtype=int)
    info = {
        "dataset_type": DATASET_TYPE,
        "total_samples": len(df),
        "benign_samples": int((y == 0).sum()),
        "suspicious_samples": int((y == 1).sum()),
        "seed": seed,
        "synthetic_disclaimer": "Synthetic behavioural scenarios only; not real-world ransomware validation.",
    }
    return df, y, info


def train_and_save_model(
    artifact_path: Path | None = None,
    samples_per_scenario: int = 60,
    seed: int = 42,
) -> Dict[str, Any]:
    df, y, dataset_info = generate_synthetic_dataset(
        samples_per_scenario=samples_per_scenario, seed=seed
    )
    X_train, X_test, y_train, y_test = train_test_split(
        df, y, test_size=0.2, random_state=seed, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        random_state=seed,
        n_jobs=1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
    }

    trained_at = datetime.now(timezone.utc)
    target_path = artifact_path or get_model_artifact_path()
    target_path.parent.mkdir(parents=True, exist_ok=True)

    bundle = {
        "model": clf,
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "algorithm": ALGORITHM_NAME,
        "feature_names": FEATURE_NAMES,
        "dataset_type": DATASET_TYPE,
        "training_samples": len(df),
        "metrics": metrics,
        "trained_at": trained_at,
    }
    joblib.dump(bundle, target_path)

    return {
        **bundle,
        "artifact_path": target_path,
        "dataset_info": dataset_info,
    }


def load_model_bundle(artifact_path: Path | None = None) -> Dict[str, Any] | None:
    target_path = artifact_path or get_model_artifact_path()
    if not target_path.exists():
        return None
    return joblib.load(target_path)
