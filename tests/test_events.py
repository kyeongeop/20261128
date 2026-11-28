"""原始事件接口测试。"""


def test_create_event(client, event_payload):
    response = client.post("/events", json=event_payload)
    assert response.status_code == 201
    data = response.json()
    assert data["id"] == 1
    assert data["title"] == event_payload["title"]
    assert data["occurred_at"].startswith("2026-11-20T02:10:00")


def test_list_events_ordered_by_occurred_at(client, event_payload):
    later = {**event_payload, "title": "稍后事件", "occurred_at": "2026-11-20T03:00:00Z"}
    earlier = {**event_payload, "title": "更早事件", "occurred_at": "2026-11-20T01:00:00Z"}
    client.post("/events", json=later)
    client.post("/events", json=earlier)

    response = client.get("/events")
    assert response.status_code == 200
    titles = [item["title"] for item in response.json()]
    assert titles == ["更早事件", "稍后事件"]


def test_get_update_and_delete_event(client, event_payload):
    event_id = client.post("/events", json=event_payload).json()["id"]

    patched = client.patch(
        f"/events/{event_id}", json={"description": "更新后的描述"}
    )
    assert patched.status_code == 200
    assert patched.json()["description"] == "更新后的描述"

    assert client.delete(f"/events/{event_id}").status_code == 204
    assert client.get(f"/events/{event_id}").status_code == 404


def test_event_not_found(client):
    assert client.get("/events/999").status_code == 404


def test_create_event_rejects_blank_title(client, event_payload):
    response = client.post("/events", json={**event_payload, "title": "   "})
    assert response.status_code == 422
