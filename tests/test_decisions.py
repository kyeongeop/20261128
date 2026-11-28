from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


def pending_candidate(client: TestClient) -> dict[str, Any]:
    candidates = client.get("/api/candidates?status=pending").json()
    assert len(candidates) == 1
    return candidates[0]


def raw_snapshot(client: TestClient) -> dict[int, dict[str, Any]]:
    return {
        record["id"]: record for record in client.get("/api/raw-events").json()
    }


@pytest.mark.parametrize(
    ("decision", "event_count", "statuses"),
    [
        ("keep", 1, ["merged"]),
        ("split", 2, ["single", "single"]),
        ("unknown", 1, ["unknown"]),
    ],
)
def test_every_decision_preserves_all_raw_records(
    paired_client: TestClient,
    decision: str,
    event_count: int,
    statuses: list[str],
) -> None:
    candidate = pending_candidate(paired_client)
    candidate_raw_ids = {source["id"] for source in candidate["sources"]}
    before = raw_snapshot(paired_client)
    assert len(before) == 2

    response = paired_client.post(
        f"/api/candidates/{candidate['id']}/decision",
        json={
            "decision": decision,
            "reviewer": "analyst-7",
            "note": f"test {decision}",
        },
    )
    assert response.status_code == 200
    body = response.json()

    assert body["candidate"]["status"] == decision
    assert body["candidate"]["reviewer"] == "analyst-7"
    assert body["candidate"]["decision_note"] == f"test {decision}"
    assert body["candidate"]["available_actions"] == []
    assert len(body["timeline_events"]) == event_count
    assert [event["status"] for event in body["timeline_events"]] == statuses

    timeline_event_ids = set()
    for event in body["timeline_events"]:
        assert event["decision"] == decision
        event_source_ids = {source["id"] for source in event["sources"]}
        assert event_source_ids <= candidate_raw_ids
        timeline_event_ids.update(event_source_ids)
    assert timeline_event_ids == candidate_raw_ids

    after = raw_snapshot(paired_client)
    assert after == before
    assert len(paired_client.get("/api/raw-events").json()) == 2

    if decision in {"keep", "unknown"}:
        event = body["timeline_events"][0]
        assert event["canonical_occurred_at_utc"] == "2026-11-28T01:14:22Z"
        assert len(event["sources"]) == 2
    else:
        times = {
            event["canonical_occurred_at_utc"]
            for event in body["timeline_events"]
        }
        assert times == {
            "2026-11-28T01:14:22Z",
            "2026-11-28T01:15:03Z",
        }


def test_decisions_are_audited_and_cannot_be_repeated(
    paired_client: TestClient,
) -> None:
    candidate = pending_candidate(paired_client)
    payload = {
        "decision": "keep",
        "reviewer": "auditor",
        "note": "same session",
    }
    first = paired_client.post(
        f"/api/candidates/{candidate['id']}/decision", json=payload
    )
    assert first.status_code == 200

    decisions = paired_client.get("/api/decisions").json()
    assert len(decisions) == 1
    assert decisions[0]["candidate_id"] == candidate["id"]
    assert decisions[0]["reviewer"] == "auditor"
    assert decisions[0]["resulting_event_ids"] == [
        first.json()["timeline_events"][0]["id"]
    ]

    repeated = paired_client.post(
        f"/api/candidates/{candidate['id']}/decision",
        json={**payload, "decision": "split"},
    )
    assert repeated.status_code == 409
    assert "already" in repeated.json()["detail"]
    assert len(paired_client.get("/api/timeline").json()) == 1


def test_candidate_not_found(client: TestClient) -> None:
    response = client.post(
        "/api/candidates/999/decision",
        json={"decision": "keep", "reviewer": "analyst"},
    )
    assert response.status_code == 404


def test_invalid_decision_is_rejected(paired_client: TestClient) -> None:
    candidate = pending_candidate(paired_client)
    response = paired_client.post(
        f"/api/candidates/{candidate['id']}/decision",
        json={"decision": "delete", "reviewer": "analyst"},
    )
    assert response.status_code == 422
