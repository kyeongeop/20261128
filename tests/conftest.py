from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.db import Database
from app.main import create_app
from app.service import TimelineService
from tests.helpers import make_event


@pytest.fixture
def database(tmp_path: Path) -> Database:
    db = Database(tmp_path / "timeline-test.db")
    db.initialize()
    return db


@pytest.fixture
def service(database: Database) -> TimelineService:
    return TimelineService(database, window_seconds=300)


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    app = create_app(tmp_path / "api-test.db", seed_demo=False)
    with TestClient(app) as test_client:
        yield test_client

@pytest.fixture
def paired_events() -> tuple[dict, dict]:
    first = make_event()
    second = make_event(
        source_key="vpn",
        source_name="VPN 网关",
        reliability=0.82,
        source_event_id="vpn-7781",
        occurred_at="2026-11-28T01:15:03Z",
        timezone_name="UTC",
    )
    return first, second


@pytest.fixture
def paired_client(
    client: TestClient, paired_events: tuple[dict[str, Any], dict[str, Any]]
) -> TestClient:
    first, second = paired_events
    assert client.post("/api/events", json=first).status_code == 201
    response = client.post("/api/events", json=second)
    assert response.status_code == 201
    assert response.json()["candidate_id"] is not None
    return client
