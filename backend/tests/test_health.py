from fastapi.testclient import TestClient
from sqlalchemy import inspect
from app.database.session import engine, init_db
from app.main import app


def test_database_tables_initialized():
    init_db()
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected = {
        "endpoint_events",
        "detection_results",
        "alerts",
        "incidents",
        "model_metadata",
    }
    assert expected.issubset(tables)


def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"
    assert data["monitoring_active"] is False
    assert data["model_trained"] is False
    assert "record_counts" in data


def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["health_url"] == "/api/v1/health"
