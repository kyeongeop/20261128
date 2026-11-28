"""假设-证据判断接口测试，覆盖核心业务不变量。"""


def _setup(client, hypothesis_payload, event_payload):
    hypothesis_id = client.post("/hypotheses", json=hypothesis_payload).json()["id"]
    event_id = client.post("/events", json=event_payload).json()["id"]
    return hypothesis_id, event_id


def test_upsert_support_assessment(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    response = client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": event_id, "stance": "support", "reason": "时间线吻合"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["stance"] == "support"
    assert data["reason"] == "时间线吻合"
    assert data["hypothesis_id"] == hypothesis_id
    assert data["event_id"] == event_id


def test_all_three_stances_accepted(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    for stance in ("support", "refute", "unknown"):
        response = client.put(
            f"/hypotheses/{hypothesis_id}/assessments",
            json={"event_id": event_id, "stance": stance, "reason": f"理由 {stance}"},
        )
        assert response.status_code == 200
        assert response.json()["stance"] == stance


def test_invalid_stance_rejected(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    response = client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": event_id, "stance": "maybe", "reason": "不确定"},
    )
    assert response.status_code == 422


def test_blank_reason_rejected(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    response = client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": event_id, "stance": "support", "reason": "   "},
    )
    assert response.status_code == 422


def test_upsert_keeps_single_row_and_updates_stance(
    client, hypothesis_payload, event_payload
):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    url = f"/hypotheses/{hypothesis_id}/assessments"
    client.put(
        url, json={"event_id": event_id, "stance": "support", "reason": "最初支持"}
    )
    response = client.put(
        url, json={"event_id": event_id, "stance": "refute", "reason": "新证据反驳"}
    )
    assert response.status_code == 200
    assert response.json()["stance"] == "refute"
    assert response.json()["reason"] == "新证据反驳"

    listing = client.get(url)
    assert listing.status_code == 200
    assert len(listing.json()) == 1


def test_assessment_requires_existing_hypothesis_and_event(
    client, hypothesis_payload, event_payload
):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    missing_hypothesis = client.put(
        "/hypotheses/999/assessments",
        json={"event_id": event_id, "stance": "support", "reason": "x"},
    )
    assert missing_hypothesis.status_code == 404

    missing_event = client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": 999, "stance": "support", "reason": "x"},
    )
    assert missing_event.status_code == 404


def test_switching_hypothesis_only_changes_view_not_event(
    client, event_payload
):
    """核心不变量：同一事件在不同假设下可有不同判断，原始事件本身不被修改。"""
    h1 = client.post(
        "/hypotheses", json={"title": "假设一", "description": ""}
    ).json()["id"]
    h2 = client.post(
        "/hypotheses", json={"title": "假设二", "description": ""}
    ).json()["id"]
    event = client.post("/events", json=event_payload).json()

    client.put(
        f"/hypotheses/{h1}/assessments",
        json={"event_id": event["id"], "stance": "support", "reason": "支持假设一"},
    )
    client.put(
        f"/hypotheses/{h2}/assessments",
        json={"event_id": event["id"], "stance": "refute", "reason": "反驳假设二"},
    )

    card1 = client.get(f"/hypotheses/{h1}/card").json()
    card2 = client.get(f"/hypotheses/{h2}/card").json()

    assert card1["timeline"][0]["assessment"]["stance"] == "support"
    assert card2["timeline"][0]["assessment"]["stance"] == "refute"
    # 两个视图中的事件是同一条原始记录，字段完全一致
    assert card1["timeline"][0]["event"] == card2["timeline"][0]["event"]
    assert card1["timeline"][0]["event"]["title"] == event_payload["title"]

    # 原始事件接口看不到任何假设立场字段
    raw_event = client.get(f"/events/{event['id']}").json()
    assert "stance" not in raw_event


def test_card_counts_aggregate_by_stance(client, event_payload):
    hypothesis_id = client.post(
        "/hypotheses", json={"title": "H", "description": ""}
    ).json()["id"]
    events = [
        client.post(
            "/events", json={**event_payload, "title": f"E{i}"}
        ).json()["id"]
        for i in range(4)
    ]
    client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": events[0], "stance": "support", "reason": "r"},
    )
    client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": events[1], "stance": "refute", "reason": "r"},
    )
    client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": events[2], "stance": "unknown", "reason": "r"},
    )

    counts = client.get(f"/hypotheses/{hypothesis_id}/card").json()["counts"]
    assert counts == {"support": 1, "refute": 1, "unknown": 1, "unassessed": 1}


def test_delete_and_recreate_assessment(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    url = f"/hypotheses/{hypothesis_id}/assessments"
    client.put(
        url, json={"event_id": event_id, "stance": "unknown", "reason": "待定"}
    )
    delete_url = f"{url}/events/{event_id}"
    assert client.delete(delete_url).status_code == 204
    assert client.get(delete_url).status_code == 404

    card = client.get(f"/hypotheses/{hypothesis_id}/card").json()
    assert card["timeline"][0]["assessment"] is None
    assert card["counts"]["unassessed"] == 1

    again = client.put(
        url, json={"event_id": event_id, "stance": "support", "reason": "重新判断"}
    )
    assert again.status_code == 200


def test_deleting_event_removes_its_assessments(client, hypothesis_payload, event_payload):
    hypothesis_id, event_id = _setup(client, hypothesis_payload, event_payload)
    client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": event_id, "stance": "support", "reason": "r"},
    )
    client.delete(f"/events/{event_id}")

    assessments = client.get(f"/hypotheses/{hypothesis_id}/assessments").json()
    assert assessments == []
    card = client.get(f"/hypotheses/{hypothesis_id}/card").json()
    assert card["timeline"] == []
