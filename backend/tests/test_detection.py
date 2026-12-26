from datetime import datetime, timedelta, timezone
from app.detection.features import FEATURE_NAMES, extract_window_features
from app.detection.model import generate_synthetic_dataset, load_model_bundle, train_and_save_model
from app.detection.service import DetectionService
from app.models.entities import Alert, DetectionResult, EndpointEvent, ModelMetadata


def test_feature_extraction_empty_and_missing_values():
    empty = extract_window_features([], window_seconds=30, min_events=3)
    assert empty["sufficient_data"] is False
    assert empty["features"]["total_events"] == 0.0
    assert set(empty["features"].keys()) == set(FEATURE_NAMES)

    now = datetime.now(timezone.utc)
    events = [
        EndpointEvent(
            id=1,
            endpoint_id="ep-1",
            event_type="file_modified",
            file_path="sandbox/a.txt",
            file_extension=".txt",
            file_size_bytes=None,
            entropy=None,
            timestamp=now,
        ),
        EndpointEvent(
            id=2,
            endpoint_id="ep-1",
            event_type="file_modified",
            file_path="sandbox/a.txt",
            file_extension=".txt",
            file_size_bytes=None,
            entropy=None,
            timestamp=now + timedelta(seconds=1),
        ),
        EndpointEvent(
            id=3,
            endpoint_id="ep-1",
            event_type="file_renamed",
            file_path="sandbox/a.locked",
            file_extension=".locked",
            file_size_bytes=200,
            entropy=None,
            timestamp=now + timedelta(seconds=2),
        ),
    ]
    res = extract_window_features(events, window_seconds=30, min_events=3, endpoint_id="ep-1")
    assert res["sufficient_data"] is True
    assert res["features"]["total_events"] == 3.0
    assert res["features"]["modify_count"] == 2.0
    assert res["features"]["rename_count"] == 1.0
    assert res["features"]["unique_files"] == 2.0
    assert res["features"]["unique_extensions"] == 2.0
    assert res["features"]["avg_entropy"] == 0.0
    assert res["features"]["avg_file_size_bytes"] == 200.0


def test_synthetic_dataset_and_model_save_load(tmp_path):
    df, y, info = generate_synthetic_dataset(samples_per_scenario=25, seed=42)
    assert info["dataset_type"] == "synthetic_behavioural_v1"
    assert len(df) == 150
    assert list(df.columns) == FEATURE_NAMES
    assert set(y.tolist()) == {0, 1}

    artifact = tmp_path / "test_rf.joblib"
    trained = train_and_save_model(artifact_path=artifact, samples_per_scenario=25, seed=42)
    assert artifact.exists()
    assert trained["metrics"]["accuracy"] >= 0.85

    loaded = load_model_bundle(artifact_path=artifact)
    assert loaded is not None
    assert loaded["model_name"] == "rf-behavioural-baseline"
    assert loaded["feature_names"] == FEATURE_NAMES


def test_detection_benign_suspicious_and_deduplication(db_session, tmp_path):
    service = DetectionService()
    artifact = tmp_path / "rf_model.joblib"
    train_res = service.train_model(db_session, samples_per_scenario=30, seed=42, artifact_path=artifact)
    assert train_res["metadata"].is_trained is True

    meta_count = db_session.query(ModelMetadata).filter(ModelMetadata.is_trained.is_(True)).count()
    assert meta_count == 1

    # Insufficient data
    insuff = service.analyze_window(db_session, endpoint_id="ep-none", window_seconds=30, min_events=3)
    assert insuff["classification"] == "Insufficient Data"
    assert insuff["detection_id"] is None

    # Benign low-frequency activity
    now = datetime.now(timezone.utc)
    for idx in range(3):
        db_session.add(
            EndpointEvent(
                endpoint_id="ep-benign",
                event_type="file_modified",
                file_path=f"sandbox/doc_{idx}.txt",
                file_extension=".txt",
                file_size_bytes=512,
                entropy=3.8,
                timestamp=now - timedelta(seconds=20 - idx * 8),
            )
        )
    db_session.commit()

    benign_res = service.analyze_window(db_session, endpoint_id="ep-benign", window_seconds=30, min_events=3)
    assert benign_res["classification"] == "Benign"
    assert benign_res["alert_created"] is False
    assert benign_res["detection_id"] is not None

    # Duplicate analysis prevention
    dup_res = service.analyze_window(db_session, endpoint_id="ep-benign", window_seconds=30, min_events=3)
    assert dup_res["deduplicated"] is True
    assert dup_res["detection_id"] == benign_res["detection_id"]

    # Suspicious / High Risk burst activity
    for idx in range(10):
        etype = "file_renamed" if idx % 3 == 0 else "file_modified"
        ext = f".enc{idx % 4}"
        db_session.add(
            EndpointEvent(
                endpoint_id="ep-suspicious",
                event_type=etype,
                file_path=f"sandbox/target_{idx % 3}{ext}",
                file_extension=ext,
                file_size_bytes=2048 + idx * 100,
                entropy=7.5,
                timestamp=now - timedelta(seconds=2) + timedelta(milliseconds=idx * 100),
            )
        )
    db_session.commit()

    susp_res = service.analyze_window(db_session, endpoint_id="ep-suspicious", window_seconds=30, min_events=3)
    assert susp_res["classification"] in ("Suspicious", "High Risk")
    assert susp_res["alert_created"] is True
    assert len(susp_res["reasons"]) >= 2

    # Only 1 alert created for the entire suspicious window (not 10 alerts)
    alerts = db_session.query(Alert).filter(Alert.endpoint_id == "ep-suspicious").all()
    assert len(alerts) == 1
    assert db_session.query(DetectionResult).count() == 2


def test_detection_api_endpoints_and_validation(client, monkeypatch, tmp_path):
    from app.detection.service import detection_service
    detection_service._model_bundle = None
    # Redirect model artifact path to tmp_path so dev models/ is untouched
    monkeypatch.setattr("app.detection.service.get_model_artifact_path", lambda: tmp_path / "api_rf.joblib")
    monkeypatch.setattr("app.detection.model.get_model_artifact_path", lambda: tmp_path / "api_rf.joblib")

    status_before = client.get("/api/v1/detection/status")
    assert status_before.status_code == 200
    assert status_before.json()["model_trained"] is False

    train_res = client.post("/api/v1/detection/train", json={"samples_per_scenario": 30, "seed": 42})
    assert train_res.status_code == 200
    assert train_res.json()["status"] == "trained"
    assert train_res.json()["model_info"]["model_trained"] is True

    model_res = client.get("/api/v1/detection/model")
    assert model_res.status_code == 200
    assert model_res.json()["dataset_type"] == "synthetic_behavioural_v1"

    # Analyze with insufficient data
    analyze_empty = client.post("/api/v1/detection/analyze", json={"window_seconds": 30, "min_events": 3})
    assert analyze_empty.status_code == 200
    assert analyze_empty.json()["classification"] == "Insufficient Data"

    # Invalid window_seconds
    invalid_req = client.post("/api/v1/detection/analyze", json={"window_seconds": 0})
    assert invalid_req.status_code == 422

    results_res = client.get("/api/v1/detection/results")
    assert results_res.status_code == 200
    assert results_res.json()["total"] == 0
