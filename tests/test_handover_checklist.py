"""案件交接清单与手写备注保留测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.helpers import auth, create_analyst, create_case, sections


def _seed_case_data(client: TestClient, owner: int, case_id: int) -> None:
    client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "未确认的温度告警",
            "occurred_at": "2026-11-28T09:00:00+08:00",
            "status": "unconfirmed",
        },
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "已确认的断电记录",
            "occurred_at": "2026-11-28T08:00:00+08:00",
            "status": "confirmed",
        },
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/hypotheses",
        json={"statement": "空调故障", "status": "open"},
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/hypotheses",
        json={"statement": "人为误操作", "status": "in_progress"},
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/hypotheses",
        json={"statement": "外部攻击（已排除）", "status": "rejected"},
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/evidence",
        json={"name": "空调日志", "status": "pending"},
        headers=auth(owner),
    )
    client.post(
        f"/cases/{case_id}/evidence",
        json={"name": "现场照片", "status": "collected"},
        headers=auth(owner),
    )


def test_handover_checklist_contains_four_sections(client: TestClient) -> None:
    alice = create_analyst(client, "alice", "Alice")
    bob = create_analyst(client, "bob", "Bob")
    case_id = create_case(client, alice)
    _seed_case_data(client, alice, case_id)

    response = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    )
    assert response.status_code == 201, response.text
    handover = response.json()
    assert handover["status"] == "draft"

    grouped = sections(handover)
    assert [e["content"] for e in grouped["unconfirmed_event"]] == [
        "未确认事件：未确认的温度告警（发生时间 2026-11-28T09:00:00+08:00）"
    ]
    assert {e["content"] for e in grouped["open_hypothesis"]} == {
        "未完成假设（待处理）：空调故障",
        "未完成假设（进行中）：人为误操作",
    }
    assert [e["content"] for e in grouped["pending_evidence"]] == [
        "待补证据：空调日志"
    ]
    permission_text = " ".join(
        e["content"] for e in grouped["permission_note"]
    )
    assert "Alice" in permission_text and "Bob" in permission_text
    assert "只读" in permission_text and "负责人" in permission_text
    assert handover["notes"] == []


def test_refresh_rebuilds_entries_but_keeps_handwritten_notes(
    client: TestClient,
) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    case_id = create_case(client, alice)
    _seed_case_data(client, alice, case_id)

    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    handover_id = handover["id"]

    # 两位分析员分别追加手写备注。
    note_one = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/notes",
        json={"content": "温度告警先查空调传感器"},
        headers=auth(alice),
    )
    assert note_one.status_code == 201
    note_two = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/notes",
        json={"content": "我会先复核断电记录"},
        headers=auth(bob),  # 待确认的接手人（只读成员）也可写备注
    )
    assert note_two.status_code == 201

    # 案件数据变化：新增一个未确认事件、补齐一个证据。
    new_event = client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "新出现的网络抖动",
            "occurred_at": "2026-11-28T10:00:00+08:00",
            "status": "unconfirmed",
        },
        headers=auth(alice),
    ).json()
    evidence_list = client.get(
        f"/cases/{case_id}/evidence", headers=auth(alice)
    ).json()
    pending_id = next(e["id"] for e in evidence_list if e["name"] == "空调日志")
    collected = client.patch(
        f"/cases/{case_id}/evidence/{pending_id}/status",
        json={"status": "collected"},
        headers=auth(alice),
    )
    assert collected.status_code == 200

    refresh = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/refresh",
        headers=auth(alice),
    )
    assert refresh.status_code == 200, refresh.text
    updated = refresh.json()

    grouped = sections(updated)
    event_refs = {e["ref_id"] for e in grouped["unconfirmed_event"]}
    assert new_event["id"] in event_refs
    assert grouped.get("pending_evidence", []) == []  # 待补证据已补齐

    # 关键断言：刷新清单不覆盖、不删除任何手写备注，且顺序保留。
    notes = updated["notes"]
    assert [n["content"] for n in notes] == [
        "温度告警先查空调传感器",
        "我会先复核断电记录",
    ]
    assert {n["analyst_id"] for n in notes} == {alice, bob}


def test_only_incoming_analyst_can_confirm(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    carol = create_analyst(client, "carol")
    case_id = create_case(client, alice)
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    handover_id = handover["id"]

    # 非成员不能确认。
    forbidden = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(carol),
    )
    assert forbidden.status_code == 403
    # 交接发起人不能代替接手人确认。
    outgoing = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(alice),
    )
    assert outgoing.status_code == 403

    confirmed = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(bob),
    )
    assert confirmed.status_code == 200, confirmed.text
    body = confirmed.json()
    assert body["status"] == "confirmed"
    assert body["confirmed_at"]


def test_confirmation_switches_owner_and_revokes_write_access(
    client: TestClient,
) -> None:
    alice = create_analyst(client, "alice", "Alice")
    bob = create_analyst(client, "bob", "Bob")
    case_id = create_case(client, alice)
    _seed_case_data(client, alice, case_id)
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    handover_id = handover["id"]
    client.post(
        f"/cases/{case_id}/handovers/{handover_id}/notes",
        json={"content": "交接备注，确认后仍须保留"},
        headers=auth(alice),
    )

    client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(bob),
    )

    case = client.get(f"/cases/{case_id}", headers=auth(bob)).json()
    assert case["owner_id"] == bob

    # 新负责人可以写。
    write_ok = client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "接手后新增的事件",
            "occurred_at": "2026-11-28T11:00:00+08:00",
        },
        headers=auth(bob),
    )
    assert write_ok.status_code == 201

    # 旧负责人只读：读得到，但写被拒。
    read_ok = client.get(f"/cases/{case_id}/events", headers=auth(alice))
    assert read_ok.status_code == 200
    write_denied = client.post(
        f"/cases/{case_id}/events",
        json={
            "title": "旧负责人尝试修改",
            "occurred_at": "2026-11-28T12:00:00+08:00",
        },
        headers=auth(alice),
    )
    assert write_denied.status_code == 403

    # 权限说明已反映新角色，且备注原样保留。
    final = client.get(
        f"/cases/{case_id}/handovers/{handover_id}", headers=auth(alice)
    ).json()
    permission_text = " ".join(
        e["content"]
        for e in final["entries"]
        if e["section"] == "permission_note"
    )
    assert "Bob" in permission_text
    assert [n["content"] for n in final["notes"]] == [
        "交接备注，确认后仍须保留"
    ]


def test_confirmed_handover_is_frozen(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    case_id = create_case(client, alice)
    handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    ).json()
    handover_id = handover["id"]
    client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(bob),
    )

    duplicate_confirm = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/confirm",
        headers=auth(bob),
    )
    assert duplicate_confirm.status_code == 409
    refresh = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/refresh",
        headers=auth(bob),
    )
    assert refresh.status_code == 409
    note = client.post(
        f"/cases/{case_id}/handovers/{handover_id}/notes",
        json={"content": "确认后不能再写备注"},
        headers=auth(bob),
    )
    assert note.status_code == 409


def test_duplicate_draft_and_self_handover_rejected(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    case_id = create_case(client, alice)

    first = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    )
    assert first.status_code == 201
    duplicate = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    )
    assert duplicate.status_code == 409

    self_handover = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": alice},
        headers=auth(alice),
    )
    assert self_handover.status_code == 400


def test_readonly_member_cannot_initiate_handover(client: TestClient) -> None:
    alice = create_analyst(client, "alice")
    bob = create_analyst(client, "bob")
    carol = create_analyst(client, "carol")
    case_id = create_case(client, alice)
    client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": bob},
        headers=auth(alice),
    )
    # bob 此时是只读成员，不能再向别人发起交接。
    response = client.post(
        f"/cases/{case_id}/handovers",
        json={"incoming_analyst_id": carol},
        headers=auth(bob),
    )
    assert response.status_code == 403
