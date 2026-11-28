from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_meta(client: TestClient) -> None:
    assert client.get("/healthz").json()["status"] == "ok"
    meta = client.get("/api/meta").json()
    assert meta["merge_window_seconds"] == 300
    assert meta["raw_events_immutable"] is True
    assert meta["decisions"] == ["keep", "split", "unknown"]


def test_analyst_console_is_served(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "冲突事件合并" in response.text
    assert 'id="candidateList"' in response.text
    assert 'id="detailPanel"' in response.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200


def test_empty_dashboard_stats(client: TestClient) -> None:
    stats = client.get("/api/stats").json()
    assert stats == {
        "raw_events": 0,
        "sources": 0,
        "pending_candidates": 0,
        "candidates": 0,
        "timeline_events": 0,
        "decisions": 0,
    }
