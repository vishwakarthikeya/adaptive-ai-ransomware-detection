from datetime import datetime, timezone
from app.models.entities import Alert, DetectionResult, EndpointEvent, Incident, ModelMetadata


def test_database_crud_and_relationships(db_session):
    evt = EndpointEvent(
        endpoint_id="ep-001",
        hostname="workstation-1",
        event_type="file_modified",
        process_name="sim_worker.exe",
        process_id=4242,
        file_path="sandbox/doc1.txt",
        file_extension=".txt",
        file_size_bytes=1024,
        entropy=6.5,
    )
    db_session.add(evt)
    db_session.commit()
    db_session.refresh(evt)

    det = DetectionResult(
        event_id=evt.id,
        classification="suspicious",
        risk_score=0.78,
        confidence=0.85,
        model_name="rf-baseline",
        model_version="0.1.0",
    )
    db_session.add(det)
    db_session.commit()
    db_session.refresh(det)

    alert = Alert(
        detection_id=det.id,
        endpoint_id="ep-001",
        severity="high",
        title="High Entropy Modification",
        message="Simulated suspicious entropy spike detected.",
        status="open",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    incident = Incident(
        alert_id=alert.id,
        endpoint_id="ep-001",
        title="Simulated Ransomware Behaviour",
        severity="high",
        action_taken="simulation_logged",
        containment_mode="simulation",
        status="open",
        notes="Awaiting analyst review.",
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    model_meta = ModelMetadata(
        model_name="rf-baseline",
        version="0.1.0",
        algorithm="RandomForestClassifier",
        is_trained=False,
    )
    db_session.add(model_meta)
    db_session.commit()

    assert len(evt.detections) == 1
    assert len(det.alerts) == 1
    assert len(alert.incidents) == 1
    assert incident.alert.id == alert.id


def test_event_ingestion_and_retrieval(client):
    payload = {
        "endpoint_id": "ep-local-01",
        "hostname": "dev-host",
        "event_type": "file_renamed",
        "process_name": "python.exe",
        "process_id": 1234,
        "file_path": r"C:\Users\alice\Documents\sandbox\sample.locked",
        "file_size_bytes": 2048,
        "entropy": 7.42,
        "behavioural_features": {"ops_per_sec": 12.5, "rename_burst": 4},
        "details": {"note": "safe simulation"},
    }
    post_res = client.post("/api/v1/events", json=payload)
    assert post_res.status_code == 201
    created = post_res.json()
    assert created["endpoint_id"] == "ep-local-01"
    assert created["file_extension"] == ".locked"
    assert created["file_path"].startswith("<USER_HOME>")
    assert "alice" not in created["file_path"]
    assert created["behavioural_features"]["ops_per_sec"] == 12.5

    get_res = client.get("/api/v1/events?endpoint_id=ep-local-01")
    assert get_res.status_code == 200
    body = get_res.json()
    assert body["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["id"] == created["id"]


def test_dashboard_summary_empty_and_populated(client, db_session):
    empty_res = client.get("/api/v1/dashboard/summary")
    assert empty_res.status_code == 200
    empty_data = empty_res.json()
    assert empty_data["total_monitored_events"] == 0
    assert empty_data["total_alerts"] == 0
    assert empty_data["open_incidents"] == 0
    assert empty_data["resolved_incidents"] == 0
    assert empty_data["latest_event_timestamp"] is None
    assert empty_data["monitoring_active"] is False
    assert empty_data["model_trained"] is False

    evt = EndpointEvent(endpoint_id="ep-1", event_type="file_created", entropy=3.1)
    db_session.add(evt)
    db_session.commit()
    db_session.refresh(evt)

    det = DetectionResult(event_id=evt.id, classification="suspicious", risk_score=0.7, confidence=0.8)
    db_session.add(det)
    db_session.commit()
    db_session.refresh(det)

    alert = Alert(detection_id=det.id, endpoint_id="ep-1", severity="medium", title="Test Alert", message="Msg")
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    inc_open = Incident(
        alert_id=alert.id,
        endpoint_id="ep-1",
        title="Open Inc",
        severity="medium",
        action_taken="logged",
        containment_mode="simulation",
        status="open",
    )
    inc_resolved = Incident(
        alert_id=alert.id,
        endpoint_id="ep-1",
        title="Resolved Inc",
        severity="low",
        action_taken="logged",
        containment_mode="simulation",
        status="resolved",
        resolved_at=datetime.now(timezone.utc),
    )
    db_session.add_all([inc_open, inc_resolved])
    db_session.commit()

    pop_res = client.get("/api/v1/dashboard/summary")
    assert pop_res.status_code == 200
    pop_data = pop_res.json()
    assert pop_data["total_monitored_events"] == 1
    assert pop_data["total_alerts"] == 1
    assert pop_data["open_alerts"] == 1
    assert pop_data["open_incidents"] == 1
    assert pop_data["resolved_incidents"] == 1
    assert pop_data["latest_event_timestamp"] is not None


def test_alert_retrieval_and_acknowledgement(client, db_session):
    evt = EndpointEvent(endpoint_id="ep-1", event_type="file_modified")
    db_session.add(evt)
    db_session.commit()
    db_session.refresh(evt)

    det = DetectionResult(event_id=evt.id, classification="ransomware", risk_score=0.95, confidence=0.92)
    db_session.add(det)
    db_session.commit()
    db_session.refresh(det)

    alert = Alert(
        detection_id=det.id,
        endpoint_id="ep-1",
        severity="critical",
        title="Critical Alert",
        message="Rapid encryption pattern simulated.",
        status="open",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    list_res = client.get("/api/v1/alerts?status=open")
    assert list_res.status_code == 200
    assert list_res.json()["total"] == 1

    ack_res = client.post(
        f"/api/v1/alerts/{alert.id}/acknowledge",
        json={"acknowledged_by": "sec-analyst"},
    )
    assert ack_res.status_code == 200
    ack_data = ack_res.json()
    assert ack_data["status"] == "acknowledged"
    assert ack_data["acknowledged_by"] == "sec-analyst"
    assert ack_data["acknowledged_at"] is not None


def test_incident_retrieval_and_detail(client, db_session):
    evt = EndpointEvent(endpoint_id="ep-2", event_type="file_renamed")
    db_session.add(evt)
    db_session.commit()
    db_session.refresh(evt)

    det = DetectionResult(event_id=evt.id, classification="suspicious", risk_score=0.81, confidence=0.88)
    db_session.add(det)
    db_session.commit()
    db_session.refresh(det)

    alert = Alert(
        detection_id=det.id,
        endpoint_id="ep-2",
        severity="high",
        title="Suspicious Rename Burst",
        message="Multiple files renamed.",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    incident = Incident(
        alert_id=alert.id,
        endpoint_id="ep-2",
        title="Incident #1",
        severity="high",
        action_taken="simulation_alert_only",
        containment_mode="simulation",
        status="open",
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    list_res = client.get("/api/v1/incidents")
    assert list_res.status_code == 200
    assert list_res.json()["total"] == 1

    detail_res = client.get(f"/api/v1/incidents/{incident.id}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["id"] == incident.id
    assert detail["alert"]["title"] == "Suspicious Rename Burst"


def test_system_status_endpoint(client):
    res = client.get("/api/v1/system/status")
    assert res.status_code == 200
    data = res.json()
    assert data["database"] == "connected"
    assert data["monitoring_active"] is False
    assert data["containment_active"] is False
    assert data["model_trained"] is False


def test_invalid_requests_and_missing_records(client):
    # Path traversal rejected
    bad_path = client.post(
        "/api/v1/events",
        json={"event_type": "file_modified", "file_path": "../../etc/passwd"},
    )
    assert bad_path.status_code == 422

    # Invalid entropy (> 8.0) rejected
    bad_entropy = client.post(
        "/api/v1/events",
        json={"event_type": "file_modified", "entropy": 12.5},
    )
    assert bad_entropy.status_code == 422

    # Missing incident
    missing_inc = client.get("/api/v1/incidents/99999")
    assert missing_inc.status_code == 404

    # Missing alert acknowledge
    missing_alert = client.post("/api/v1/alerts/99999/acknowledge")
    assert missing_alert.status_code == 404

    # Invalid path param ID
    invalid_id = client.get("/api/v1/incidents/0")
    assert invalid_id.status_code == 422
