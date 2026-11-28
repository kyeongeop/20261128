"""案件资源与基础权限测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.helpers import auth, create_analyst, create_case


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_missing_analyst_header_rejected(client: TestClient) -> None:
    response = client.get("/cases")
    assert response.status_code == 401


def test_unknown_analyst_rejected(client: TestClient) -> None:
    response = client.get("/cases", headers=auth(999))
    assert response.status_code == 401


def test_owner_can_write_resources(client: TestClient) -> None:
    owner = create_analyst(client, "alice")
    case_id = create_case(client, owner)

    event = client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "机房温度告警",
            "occurred_at": "2026-11-28T09:00:00+08:00",
            "status": "unconfirmed",
        },
        headers=auth(owner),
    )
    assert event.status_code == 201
    assert event.json()["status"] == "unconfirmed"

    hypothesis = client.post(
        f"/cases/{case_id}/hypotheses",
        json={"statement": "空调故障导致过热", "status": "open"},
        headers=auth(owner),
    )
    assert hypothesis.status_code == 201

    evidence = client.post(
        f"/cases/{case_id}/evidence",
        json={"name": "空调运行日志", "status": "pending"},
        headers=auth(owner),
    )
    assert evidence.status_code == 201

    listing = client.get(f"/cases/{case_id}/events", headers=auth(owner))
    assert listing.status_code == 200
    assert len(listing.json()) == 1


def test_non_member_cannot_access_case(client: TestClient) -> None:
    owner = create_analyst(client, "alice")
    outsider = create_analyst(client, "mallory")
    case_id = create_case(client, owner)

    response = client.get(f"/cases/{case_id}", headers=auth(outsider))
    assert response.status_code == 403


def test_case_list_only_returns_memberships(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    create_case(client, alice)

    bob_cases = client.get("/cases", headers=auth(bob)).json()
    assert bob_cases == []
    alice_cases = client.get("/cases", headers=auth(alice)).json()
    assert len(alice_cases) == 1
