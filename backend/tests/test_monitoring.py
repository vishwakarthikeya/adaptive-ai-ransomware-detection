import time
from pathlib import Path
import httpx
import pytest
from app.monitoring.service import MonitoringService
from app.monitoring.telemetry_collector import HttpTelemetrySubmitter
from app.schemas.telemetry import EndpointEventCreate


@pytest.fixture()
def isolated_monitor():
    service = MonitoringService()
    yield service
    service.stop()


def test_monitoring_startup_shutdown_and_status(isolated_monitor, tmp_path):
    status_before = isolated_monitor.get_status()
    assert status_before["monitoring_active"] is False

    started = isolated_monitor.start(watch_dir=str(tmp_path), submit_fn=lambda evt: True)
    assert started["monitoring_active"] is True
    assert isolated_monitor.is_active() is True

    stopped = isolated_monitor.stop()
    assert stopped["monitoring_active"] is False
    assert isolated_monitor.is_active() is False


def test_monitoring_missing_directory_and_duplicate_start(isolated_monitor, tmp_path):
    missing_dir = tmp_path / "does_not_exist"
    with pytest.raises(Exception) as exc_info:
        isolated_monitor.start(watch_dir=str(missing_dir), submit_fn=lambda evt: True)
    assert exc_info.value.code == "MONITOR_DIR_NOT_FOUND"

    isolated_monitor.start(watch_dir=str(tmp_path), submit_fn=lambda evt: True)
    with pytest.raises(Exception) as dup_exc:
        isolated_monitor.start(watch_dir=str(tmp_path), submit_fn=lambda evt: True)
    assert dup_exc.value.code == "MONITORING_ALREADY_RUNNING"


def test_watchdog_detects_create_modify_rename_delete(isolated_monitor, tmp_path, client):
    captured_events: list[EndpointEventCreate] = []

    def _submit_to_test_api(evt: EndpointEventCreate) -> bool:
        captured_events.append(evt)
        resp = client.post("/api/v1/events", json=evt.model_dump(mode="json"))
        return resp.status_code == 201

    isolated_monitor.start(watch_dir=str(tmp_path), submit_fn=_submit_to_test_api)

    test_file = Path(tmp_path) / "sample_doc.txt"
    test_file.write_text("initial content", encoding="utf-8")
    time.sleep(0.2)

    test_file.write_text("modified content", encoding="utf-8")
    time.sleep(0.2)

    renamed_file = Path(tmp_path) / "sample_doc.renamed"
    test_file.rename(renamed_file)
    time.sleep(0.2)

    renamed_file.unlink()

    # Wait up to 3s for background collector to flush
    for _ in range(30):
        status = isolated_monitor.get_status()
        if status["events_submitted"] >= 4:
            break
        time.sleep(0.1)

    isolated_monitor.stop()

    event_types = {evt.event_type for evt in captured_events}
    assert "file_created" in event_types
    assert "file_modified" in event_types
    assert "file_renamed" in event_types
    assert "file_deleted" in event_types

    # Verify events were persisted in SQLite via POST /api/v1/events
    persisted = client.get("/api/v1/events").json()
    assert persisted["total"] >= 4


def test_http_telemetry_submitter_retries_and_succeeds():
    attempts = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] < 2:
            return httpx.Response(503, json={"detail": "temporarily unavailable"})
        return httpx.Response(201, json={"id": 1})

    mock_client = httpx.Client(transport=httpx.MockTransport(_handler))
    submitter = HttpTelemetrySubmitter(
        events_url="http://testserver/api/v1/events",
        max_retries=3,
        retry_backoff=0.01,
        client=mock_client,
    )
    evt = EndpointEventCreate(event_type="file_created", file_path="sandbox/test.txt")
    assert submitter(evt) is True
    assert attempts["count"] == 2
    mock_client.close()


def test_monitoring_api_endpoints(client, tmp_path):
    res_status = client.get("/api/v1/monitoring/status")
    assert res_status.status_code == 200
    assert res_status.json()["monitoring_active"] is False

    res_start = client.post(
        "/api/v1/monitoring/start",
        json={"watch_dir": str(tmp_path)},
    )
    assert res_start.status_code == 200
    assert res_start.json()["monitoring_active"] is True

    # Duplicate start via API returns 409
    res_dup = client.post("/api/v1/monitoring/start", json={"watch_dir": str(tmp_path)})
    assert res_dup.status_code == 409

    res_stop = client.post("/api/v1/monitoring/stop")
    assert res_stop.status_code == 200
    assert res_stop.json()["monitoring_active"] is False
