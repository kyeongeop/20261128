"""边界场景：空清单、只读成员写保护、备注校验。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.helpers import auth, create_analyst, create_case, sections


def test_empty_case_handover_still_lists_permissions(client: TestClient) -> None:
    alice = create_analyst(client, "alice", "Alice")
    bob = create_analyst(client, "bob", "Bob")
    case_id = create_case(client, alice)

    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    grouped = sections(handover)
    assert grouped.get("unconfirmed_event", []) == []
    assert grouped.get("open_hypothesis", []) == []
    assert grouped.get("pending_evidence", []) == []
    # 没有待办事项时，权限说明仍然必须存在。
    assert len(grouped["permission_note"]) >= 2


def test_readonly_member_cannot_change_status_after_confirmation(
    client: TestClient,
) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    case_id = create_case(client, alice)
    event = client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "待确认事件",
            "occurred_at": "2026-11-28T09:00:00+08:00",
        },
        headers=auth(alice),
    ).json()
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    client.post(
        f"/cases/{case_id}/handovers/{handover['id']}/confirm",
        headers=auth(bob),
    )

    denied = client.patch(
        f"/cases/{case_id}/events/{event['id']}/status",
        json={"status": "confirmed"},
        headers=auth(alice),
    )
    assert denied.status_code == 403

    allowed = client.patch(
        f"/cases/{case_id}/events/{event['id']}/status",
        json={"status": "confirmed"},
        headers=auth(bob),
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "confirmed"


def test_blank_note_rejected(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    case_id = create_case(client, alice)
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    response = client.post(
        f"/cases/{case_id}/handovers/{handover['id']}/notes",
        json={"content": "   "},
        headers=auth(alice),
    )
    assert response.status_code == 422


def test_handover_not_visible_to_non_member(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    carol = create_analyst(client, "carol")
    case_id = create_case(client, alice)
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    response = client.get(
        f"/cases/{case_id}/handovers/{handover['id']}", headers=auth(carol)
    )
    assert response.status_code == 403
