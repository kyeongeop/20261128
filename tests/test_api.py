from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

ADMIN = {"Authorization": "Bearer admin-token"}
VIEWER = {"Authorization": "Bearer viewer-token"}
REPORTER = {"Authorization": "Bearer reporter-token"}

LOG_LINES = [
    "2026-11-28T10:00:01Z INFO service started",
    "2026-11-28T10:02:11Z WARN latency spike p99=2.3s",
    "2026-11-28T10:02:13Z ERROR db connection refused",
    "2026-11-28T10:02:40Z INFO failover complete",
]


@pytest.fixture()
def client(tmp_path):
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    (evidence_root / "app.log").write_text("\n".join(LOG_LINES) + "\n")
    app = create_app(
        db_path=str(tmp_path / "timeline.db"),
        evidence_root=str(evidence_root),
    )
    with TestClient(app) as test_client:
        test_client.evidence_root = evidence_root
        yield test_client


def _create_event(client, line_no=3, headers=ADMIN):
    payload = {
        "title": "DB outage",
        "detail": "primary db unreachable",
        "occurred_at": "2026-11-28T10:02:13Z",
        "evidence": [{"file_path": "app.log", "line_no": line_no}],
    }
    resp = client.post("/events", json=payload, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_create_event_captures_stable_locator(client):
    event = _create_event(client)
    link = event["evidence"][0]
    assert link["file_path"] == "app.log"
    assert link["line_no"] == 3
    assert link["byte_offset"] == len(LOG_LINES[0]) + 1 + len(LOG_LINES[1]) + 1
    assert len(link["line_hash"]) == 12
    assert len(link["file_hash"]) == 12


def test_resolve_valid_link_returns_line(client):
    event = _create_event(client)
    link_id = event["evidence"][0]["id"]
    resp = client.get(f"/evidence/{link_id}/resolve", headers=VIEWER)
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "valid"
    assert body["line_content"] == LOG_LINES[2]
    assert body["line_no"] == 3


def test_resolve_after_file_update_is_stale_not_relocated(client):
    event = _create_event(client)
    link_id = event["evidence"][0]["id"]
    log = client.evidence_root / "app.log"
    # Insert a line before the target; the original line still exists at line 4.
    log.write_text("2026-11-28T09:59:00Z INFO rotated\n" + log.read_text())
    resp = client.get(f"/evidence/{link_id}/resolve", headers=VIEWER)
    assert resp.status_code == 410
    body = resp.json()["detail"]
    assert body["status"] == "stale"
    assert body["reason"] == "file_changed"
    assert "line_content" not in body


def test_resolve_after_file_delete_is_stale(client):
    event = _create_event(client)
    link_id = event["evidence"][0]["id"]
    (client.evidence_root / "app.log").unlink()
    resp = client.get(f"/evidence/{link_id}/resolve", headers=VIEWER)
    assert resp.status_code == 410
    assert resp.json()["detail"]["reason"] == "file_missing"


def test_resolve_requires_authentication(client):
    event = _create_event(client)
    link_id = event["evidence"][0]["id"]
    assert client.get(f"/evidence/{link_id}/resolve").status_code == 401
    bad = {"Authorization": "Bearer nope"}
    assert client.get(f"/evidence/{link_id}/resolve", headers=bad).status_code == 401


def test_resolve_requires_evidence_read_permission(client):
    event = _create_event(client)
    link_id = event["evidence"][0]["id"]
    resp = client.get(f"/evidence/{link_id}/resolve", headers=REPORTER)
    assert resp.status_code == 403


def test_create_event_requires_write_permission(client):
    payload = {
        "title": "x",
        "occurred_at": "2026-11-28T10:00:00Z",
        "evidence": [],
    }
    assert client.post("/events", json=payload, headers=VIEWER).status_code == 403
    assert client.post("/events", json=payload).status_code == 401


def test_list_and_get_events(client):
    event = _create_event(client)
    resp = client.get("/events", headers=VIEWER)
    assert resp.status_code == 200
    assert [e["id"] for e in resp.json()] == [event["id"]]
    resp = client.get(f"/events/{event['id']}", headers=VIEWER)
    assert resp.status_code == 200
    assert resp.json()["evidence"][0]["line_no"] == 3


def test_evidence_line_out_of_range_rejected(client):
    payload = {
        "title": "bad",
        "occurred_at": "2026-11-28T10:00:00Z",
        "evidence": [{"file_path": "app.log", "line_no": 99}],
    }
    resp = client.post("/events", json=payload, headers=ADMIN)
    assert resp.status_code == 422


def test_evidence_path_escape_rejected(client):
    payload = {
        "title": "bad",
        "occurred_at": "2026-11-28T10:00:00Z",
        "evidence": [{"file_path": "../secret.txt", "line_no": 1}],
    }
    resp = client.post("/events", json=payload, headers=ADMIN)
    assert resp.status_code == 422


def test_missing_file_rejected_at_capture(client):
    payload = {
        "title": "bad",
        "occurred_at": "2026-11-28T10:00:00Z",
        "evidence": [{"file_path": "gone.log", "line_no": 1}],
    }
    resp = client.post("/events", json=payload, headers=ADMIN)
    assert resp.status_code == 422
