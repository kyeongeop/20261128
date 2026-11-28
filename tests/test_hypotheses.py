"""假设与假设卡片接口测试。"""


def _create_event(client, **overrides):
    payload = {
        "title": "事件",
        "description": "",
        "source": "",
        "occurred_at": "2026-11-20T02:10:00Z",
        **overrides,
    }
    return client.post("/events", json=payload).json()


def test_create_and_list_hypothesis(client, hypothesis_payload):
    response = client.post("/hypotheses", json=hypothesis_payload)
    assert response.status_code == 201
    assert response.json()["title"] == hypothesis_payload["title"]

    listing = client.get("/hypotheses")
    assert listing.status_code == 200
    assert len(listing.json()) == 1


def test_card_contains_all_events_with_null_assessment(
    client, hypothesis_payload, event_payload
):
    hypothesis_id = client.post("/hypotheses", json=hypothesis_payload).json()["id"]
    client.post("/events", json=event_payload)

    response = client.get(f"/hypotheses/{hypothesis_id}/card")
    assert response.status_code == 200
    card = response.json()
    assert len(card["timeline"]) == 1
    assert card["timeline"][0]["assessment"] is None
    assert card["timeline"][0]["event"]["title"] == event_payload["title"]
    assert card["counts"] == {
        "support": 0,
        "refute": 0,
        "unknown": 0,
        "unassessed": 1,
    }


def test_card_404_for_missing_hypothesis(client):
    assert client.get("/hypotheses/42/card").status_code == 404


def test_delete_hypothesis_does_not_touch_events(client, hypothesis_payload, event_payload):
    hypothesis_id = client.post("/hypotheses", json=hypothesis_payload).json()["id"]
    event = _create_event(client)
    client.put(
        f"/hypotheses/{hypothesis_id}/assessments",
        json={"event_id": event["id"], "stance": "support", "reason": "时间吻合"},
    )

    assert client.delete(f"/hypotheses/{hypothesis_id}").status_code == 204
    assert client.get(f"/events/{event['id']}").status_code == 200
    assert client.get(f"/hypotheses/{hypothesis_id}").status_code == 404


def test_blank_hypothesis_title_rejected(client):
    response = client.post("/hypotheses", json={"title": ""})
    assert response.status_code == 422
