from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.db import Database
from tests.helpers import make_event


def candidate_from(client: TestClient) -> dict[str, Any]:
    pending = client.get("/api/candidates?status=pending").json()
    assert len(pending) == 1
    return pending[0]


def test_candidate_keeps_source_times_and_shows_field_diffs(
    paired_client: TestClient,
) -> None:
    candidate = candidate_from(paired_client)

    assert candidate["status"] == "pending"
    assert candidate["confidence"] > 0.8
    assert candidate["confidence_label"] == "high"
    assert candidate["time_delta_seconds"] == 41
    assert candidate["available_actions"] == ["keep", "split", "unknown"]

    sources = {source["source_key"]: source for source in candidate["sources"]}
    assert sources["sso"]["occurred_at"] == "2026-11-28T09:14:22+08:00"
    assert sources["vpn"]["occurred_at"] == "2026-11-28T01:15:03Z"
    assert sources["sso"]["occurred_at_utc"] == "2026-11-28T01:14:22Z"
    assert sources["vpn"]["occurred_at_utc"] == "2026-11-28T01:15:03Z"

    diffs = {diff["field"]: diff for diff in candidate["field_diffs"]}
    assert diffs["occurred_at"]["same"] is False
    assert diffs["ip"]["same"] is True
    assert diffs["ip"]["values"][0]["value"] == "203.0.113.24"
    assert diffs["occurred_at"]["affects_confidence"] is False
    assert len(diffs["occurred_at"]["values"]) == 2

    factors = candidate["confidence_factors"]
    assert factors["time_agreement"] > 0.86
    assert factors["field_agreement"] == 1.0
    assert factors["source_reliability"] == 0.885


def test_field_difference_lowers_confidence(paired_client: TestClient) -> None:
    base = candidate_from(paired_client)
    response = paired_client.post(
        "/api/events",
        json=make_event(
            source_key="sso",
            source_name="企业 SSO",
            source_event_id="sso-bob-2",
            actor="bob@example.com",
            occurred_at="2026-11-28T02:00:00Z",
            fields={
                "ip": "203.0.113.24",
                "device": "MacBook Pro",
                "location": "上海",
                "auth_method": "password",
            },
        ),
    )
    assert response.status_code == 201
    response = paired_client.post(
        "/api/events",
        json=make_event(
            source_key="vpn",
            source_name="VPN 网关",
            reliability=0.82,
            source_event_id="vpn-bob-2",
            actor="bob@example.com",
            occurred_at="2026-11-28T02:00:30Z",
            timezone_name="UTC",
            fields={
                "ip": "198.51.100.99",
                "device": "Windows 11",
                "location": "北京",
                "auth_method": "password+mfa",
            },
        ),
    )
    assert response.status_code == 201
    assert response.json()["candidate_id"] is not None

    candidates = paired_client.get("/api/candidates?status=pending").json()
    changed = next(item for item in candidates if item["actor"] == "bob@example.com")
    assert changed["confidence"] < base["confidence"]
    assert changed["confidence_factors"]["field_agreement"] == 0
    assert changed["confidence_factors"]["different_field_count"] == 4


def test_events_outside_window_do_not_create_candidate(
    client: TestClient,
) -> None:
    assert client.post("/api/events", json=make_event()).status_code == 201
    response = client.post(
        "/api/events",
        json=make_event(
            source_key="vpn",
            source_name="VPN 网关",
            source_event_id="vpn-late",
            occurred_at="2026-11-28T01:25:00Z",
        ),
    )
    assert response.status_code == 201
    assert response.json()["candidate_id"] is None
    assert client.get("/api/candidates").json() == []


def test_duplicate_source_event_is_rejected(client: TestClient) -> None:
    event = make_event()
    assert client.post("/api/events", json=event).status_code == 201
    duplicate = client.post("/api/events", json=event)
    assert duplicate.status_code == 409
    assert "source_event_id" in duplicate.json()["detail"]
    assert len(client.get("/api/raw-events").json()) == 1


def test_timestamp_requires_timezone(client: TestClient) -> None:
    response = client.post(
        "/api/events",
        json=make_event(occurred_at="2026-11-28T09:14:22"),
    )
    assert response.status_code == 422


def test_raw_events_are_immutable(database: Database) -> None:
    with database.transaction() as connection:
        connection.execute(
            """
            INSERT INTO sources
                (system_key, display_name, reliability, created_at, updated_at)
            VALUES ('sso', 'SSO', 0.9, 'now', 'now')
            """
        )
        connection.execute(
            """
            INSERT INTO raw_events
                (source_id, source_event_id, event_type, actor, occurred_at,
                 occurred_at_utc, timezone, fields_json, ingested_at)
            VALUES (1, 'raw-1', 'login', 'alice', 'raw-time',
                    '2026-11-28T01:00:00Z', 'UTC', '{}', 'now')
            """
        )

    for statement in (
        "UPDATE raw_events SET actor = 'mallory'",
        "DELETE FROM raw_events",
    ):
        try:
            with database.transaction() as connection:
                connection.execute(statement)
        except Exception as exc:
            assert "immutable" in str(exc)
        else:
            raise AssertionError("raw event mutation should be rejected")
