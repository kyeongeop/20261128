from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

INCIDENT_ID = "INC-2026-1128-07"


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(tmp_path / "timeline-test.db")
    with TestClient(app) as test_client:
        yield test_client


def corrected_events(client: TestClient) -> list[dict]:
    response = client.get(f"/api/incidents/{INCIDENT_ID}/timeline?view=corrected")
    assert response.status_code == 200
    return [item for item in response.json()["items"] if item["item_type"] == "event"]


def test_health_and_incident_list(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}

    incidents = client.get("/api/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["id"] == INCIDENT_ID
    assert incidents[0]["host_count"] == 3
    assert incidents[0]["event_count"] == 12


def test_corrected_view_restores_attack_order(client: TestClient) -> None:
    response = client.get(f"/api/incidents/{INCIDENT_ID}/timeline?view=corrected")
    payload = response.json()
    events = [item for item in payload["items"] if item["item_type"] == "event"]

    assert [event["host_name"] for event in events[:3]] == ["db-02", "db-02", "web-01"]
    assert events[0]["title"] == "12 次数据库登录失败"
    assert events[2]["title"] == "发现复用凭据 SSH 登录"
    assert payload["summary"]["order_changed"] is True
    assert payload["summary"]["jump_count"] == 2


def test_raw_view_differs_and_contains_two_breakpoints(client: TestClient) -> None:
    response = client.get(f"/api/incidents/{INCIDENT_ID}/timeline?view=raw")
    payload = response.json()
    events = [item for item in payload["items"] if item["item_type"] == "event"]
    breaks = [item for item in payload["items"] if item["item_type"] == "clock_jump"]

    assert events[0]["title"] == "发现复用凭据 SSH 登录"
    assert len(breaks) == 2
    assert all(item["host_name"] == "edge-gw" for item in breaks)
    assert all(item["display_at"] == item["raw_at"] for item in breaks)


def test_host_segments_expose_confidence_intervals(client: TestClient) -> None:
    payload = client.get(f"/api/incidents/{INCIDENT_ID}/timeline?view=corrected").json()
    edge = next(host for host in payload["hosts"] if host["id"] == "edge-gw")

    assert len(edge["segments"]) == 3
    assert edge["sample_count"] == 12
    assert edge["jump_count"] == 2
    for segment in edge["segments"]:
        assert segment["confidence"]["low_ms"] < segment["offset_ms"]
        assert segment["confidence"]["high_ms"] > segment["offset_ms"]
    assert edge["segments"][0]["offset_ms"] < 0
    assert edge["segments"][1]["offset_ms"] > 0
    assert edge["segments"][2]["offset_ms"] < 0


def test_manual_correction_updates_all_segments_and_can_be_reset(
    client: TestClient,
) -> None:
    before = corrected_events(client)
    batch_read = next(
        event for event in before if event["title"] == "批量读取 customer_profile"
    )

    response = client.put(
        "/api/hosts/db-02/correction?view=corrected",
        json={
            "offset_ms": -30_000,
            "confidence_ms": 500,
            "note": "NTP 复核",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    db_host = next(host for host in payload["hosts"] if host["id"] == "db-02")
    after = [item for item in payload["items"] if item["item_type"] == "event"]
    batch_read_after = next(
        event for event in after if event["title"] == "批量读取 customer_profile"
    )

    assert db_host["correction"]["active"] is True
    assert db_host["correction"]["source"] == "manual"
    assert db_host["correction"]["note"] == "NTP 复核"
    assert db_host["offset_ms"] == -30_000
    assert db_host["confidence"]["low_ms"] == -30_500
    assert db_host["confidence"]["high_ms"] == -29_500
    expected_shift = -30_000 - before[0]["offset_ms"]
    assert (
        batch_read_after["corrected_at_ms"] - batch_read["corrected_at_ms"]
        == expected_shift
    )
    assert batch_read_after["raw_at_ms"] == batch_read["raw_at_ms"]

    reset = client.delete("/api/hosts/db-02/correction?view=corrected")
    assert reset.status_code == 200
    db_host_reset = next(
        host for host in reset.json()["hosts"] if host["id"] == "db-02"
    )
    assert db_host_reset["correction"]["active"] is False
    assert db_host_reset["offset_ms"] == -31_230


def test_correction_conflicts_return_validation_and_not_found(
    client: TestClient,
) -> None:
    invalid = client.put(
        "/api/hosts/db-02/correction",
        json={"offset_ms": 999_999_999, "confidence_ms": -1},
    )
    assert invalid.status_code == 422

    missing = client.put(
        "/api/hosts/missing/correction",
        json={"offset_ms": 0, "confidence_ms": 250},
    )
    assert missing.status_code == 404


def test_unknown_incident_returns_404(client: TestClient) -> None:
    response = client.get("/api/incidents/unknown/timeline?view=corrected")

    assert response.status_code == 404
