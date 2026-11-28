"""API tests for rule and exception management."""


def test_seed_rules_and_meta(client):
    resp = client.get("/api/rules")
    assert resp.status_code == 200
    rules = resp.json()
    assert len(rules) == 8
    assert rules[0]["name"] == "critical-internet-high"
    assert all(rule["active"] for rule in rules)

    meta = client.get("/api/policy/meta").json()
    assert meta["policy_version"] == 1


def test_create_rule_bumps_policy_version(client):
    payload = {
        "name": "custom-zero-day",
        "description": "自定义",
        "reachability": "internet",
        "asset_exposure": "public",
        "data_level": "high",
        "days": 3,
        "priority": 5,
    }
    resp = client.post("/api/rules", json=payload)
    assert resp.status_code == 201
    assert resp.json()["version"] == 1
    assert client.get("/api/policy/meta").json()["policy_version"] == 2


def test_duplicate_rule_name_conflicts(client):
    payload = {
        "name": "critical-internet-high",
        "days": 3,
    }
    resp = client.post("/api/rules", json=payload)
    assert resp.status_code == 409


def test_update_and_delete_rule(client):
    rule_id = client.get("/api/rules").json()[0]["id"]
    resp = client.patch(f"/api/rules/{rule_id}", json={"days": 5, "priority": 2})
    assert resp.status_code == 200
    body = resp.json()
    assert body["days"] == 5
    assert body["version"] == 2

    resp = client.patch(f"/api/rules/{rule_id}", json={"reachability": "bogus"})
    assert resp.status_code == 422

    assert client.delete(f"/api/rules/{rule_id}").status_code == 204
    assert client.delete(f"/api/rules/{rule_id}").status_code == 404


def test_wildcard_rule_accepts_null_dimensions(client):
    resp = client.post(
        "/api/rules",
        json={"name": "catch-all-90", "days": 90, "priority": 900},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["reachability"] is None
    assert body["data_level"] is None


def test_exception_crud_and_validation(client):
    resp = client.post(
        "/api/exceptions",
        json={
            "title": "春节封网",
            "extension_days": 10,
            "effective_from": "2026-01-01T00:00:00Z",
            "effective_to": "2026-03-01T00:00:00Z",
        },
    )
    assert resp.status_code == 201
    exc_id = resp.json()["id"]

    bad = client.post(
        "/api/exceptions",
        json={
            "title": "窗口倒置",
            "extension_days": 1,
            "effective_from": "2026-03-01T00:00:00Z",
            "effective_to": "2026-01-01T00:00:00Z",
        },
    )
    assert bad.status_code == 400

    patched = client.patch(f"/api/exceptions/{exc_id}", json={"status": "revoked"})
    assert patched.status_code == 200
    assert patched.json()["status"] == "revoked"


def test_negative_days_rejected(client):
    resp = client.post("/api/rules", json={"name": "bad", "days": -1})
    assert resp.status_code == 422
    resp = client.post(
        "/api/exceptions",
        json={
            "title": "bad",
            "extension_days": -2,
            "effective_from": "2026-01-01T00:00:00Z",
            "effective_to": "2026-02-01T00:00:00Z",
        },
    )
    assert resp.status_code == 422
