"""End-to-end tests: snapshot isolation and explicit recalculation."""


def _create_case(client, external_id="VULN-1", exception_ids=None):
    return client.post(
        "/api/vulnerabilities",
        json={
            "external_id": external_id,
            "title": "RCE 漏洞",
            "severity": "critical",
            "reachability": "internet",
            "asset_exposure": "public",
            "data_level": "high",
            "discovered_at": "2026-11-01T00:00:00Z",
            "exception_ids": exception_ids or [],
        },
    )


def test_case_captures_matched_rule_and_due_date(client):
    resp = _create_case(client)
    assert resp.status_code == 201
    case = resp.json()
    assert case["rule_name"] == "critical-internet-high"
    assert case["base_days"] == 7
    assert case["due_at"] == "2026-11-08T00:00:00Z"
    assert case["policy_version"] == 1
    assert case["matched_rule"]["snapshot"]["name"] == "critical-internet-high"

    history = client.get("/api/vulnerabilities/1/history").json()
    assert len(history) == 1
    assert history[0]["event_type"] == "created"


def test_case_with_exception_extends_deadline(client):
    exc = client.post(
        "/api/exceptions",
        json={
            "title": "封网",
            "extension_days": 14,
            "effective_from": "2026-10-01T00:00:00Z",
            "effective_to": "2026-12-31T00:00:00Z",
        },
    ).json()
    case = _create_case(client, "VULN-2", [exc["id"]]).json()
    assert case["extension_days"] == 14
    assert case["due_at"] == "2026-11-22T00:00:00Z"
    assert case["exception_ids"] == [exc["id"]]
    assert case["exception_snapshot"][0]["title"] == "封网"


def test_rule_change_does_not_touch_existing_case(client):
    case = _create_case(client).json()
    assert case["due_at"] == "2026-11-08T00:00:00Z"

    rule_id = case["rule_id"]
    client.patch(f"/api/rules/{rule_id}", json={"days": 30})

    fetched = client.get("/api/vulnerabilities/1").json()
    assert fetched["due_at"] == "2026-11-08T00:00:00Z"
    assert fetched["base_days"] == 7
    assert fetched["policy_version"] == 1
    assert fetched["rule_snapshot"]["days"] == 7

    new_case = _create_case(client, "VULN-NEW").json()
    assert new_case["due_at"] == "2026-12-01T00:00:00Z"
    assert new_case["policy_version"] == 2
    assert new_case["rule_version"] == 2


def test_explicit_batch_recalculation_updates_only_matched_cases(client):
    case = _create_case(client).json()
    client.patch(f"/api/rules/{case['rule_id']}", json={"days": 30})

    resp = client.post(
        "/api/recalculations",
        json={"reason": "SLA 策略季度更新"},
    )
    assert resp.status_code == 202
    batch = resp.json()
    assert batch["matched_count"] == 1
    assert batch["changed_count"] == 1
    assert batch["changed_vulnerability_ids"] == [1]

    updated = client.get("/api/vulnerabilities/1").json()
    assert updated["due_at"] == "2026-12-01T00:00:00Z"
    assert updated["base_days"] == 30
    assert updated["policy_version"] == 2

    history = client.get("/api/vulnerabilities/1/history").json()
    assert [item["event_type"] for item in history] == ["created", "recalculated"]
    assert history[1]["old_due_at"] == "2026-11-08T00:00:00Z"
    assert history[1]["new_due_at"] == "2026-12-01T00:00:00Z"
    assert history[1]["reason"] == "SLA 策略季度更新"

    batches = client.get("/api/recalculations").json()
    assert len(batches) == 1
    assert batches[0]["changed_count"] == 1


def test_recalculation_skips_terminal_cases_by_default(client):
    case = _create_case(client).json()
    client.patch(
        f"/api/vulnerabilities/{case['id']}/status",
        json={"status": "resolved"},
    )
    client.patch(f"/api/rules/{case['rule_id']}", json={"days": 30})

    batch = client.post("/api/recalculations", json={}).json()
    assert batch["matched_count"] == 0

    forced = client.post(
        "/api/recalculations",
        json={"include_terminal": True},
    ).json()
    assert forced["matched_count"] == 1
    assert forced["changed_count"] == 1


def test_recalculation_for_explicit_id_list(client):
    first = _create_case(client, "VULN-A").json()
    second = _create_case(client, "VULN-B").json()
    client.patch(f"/api/rules/{first['rule_id']}", json={"days": 30})

    batch = client.post(
        "/api/recalculations",
        json={"vulnerability_ids": [second["id"]]},
    ).json()
    assert batch["matched_count"] == 1
    assert batch["changed_vulnerability_ids"] == [second["id"]]

    missing = client.post(
        "/api/recalculations",
        json={"vulnerability_ids": [999]},
    )
    assert missing.status_code == 404


def test_recalculation_idempotent_when_nothing_changed(client):
    _create_case(client)
    first = client.post("/api/recalculations", json={}).json()
    assert first["changed_count"] == 0
    second = client.post("/api/recalculations", json={}).json()
    assert second["matched_count"] == 1
    assert second["changed_count"] == 0
    history = client.get("/api/vulnerabilities/1/history").json()
    assert len(history) == 1


def test_invalid_exception_on_case_creation_returns_400(client):
    exc = client.post(
        "/api/exceptions",
        json={
            "title": "未来才生效",
            "extension_days": 5,
            "effective_from": "2027-01-01T00:00:00Z",
            "effective_to": "2027-06-01T00:00:00Z",
        },
    ).json()
    resp = _create_case(client, "VULN-X", [exc["id"]])
    assert resp.status_code == 400
    assert "不在生效时间窗" in resp.json()["detail"]


def test_preview_does_not_persist_anything(client):
    resp = client.post(
        "/api/policy/preview",
        json={
            "reachability": "internet",
            "asset_exposure": "public",
            "data_level": "high",
            "anchor_at": "2026-11-01T00:00:00Z",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["rule"]["name"] == "critical-internet-high"
    assert body["due_at"] == "2026-11-08T00:00:00Z"
    assert client.get("/api/vulnerabilities").json() == []


def test_recalc_with_empty_id_list_is_rejected(client):
    resp = client.post(
        "/api/recalculations", json={"vulnerability_ids": []}
    )
    assert resp.status_code == 400


def test_recalc_reports_missing_exception_as_400(client):
    exc = client.post(
        "/api/exceptions",
        json={
            "title": "临时例外",
            "extension_days": 5,
            "effective_from": "2026-10-01T00:00:00Z",
            "effective_to": "2026-12-31T00:00:00Z",
        },
    ).json()
    _create_case(client, "VULN-DEL", [exc["id"]])
    client.delete(f"/api/exceptions/{exc['id']}")

    resp = client.post("/api/recalculations", json={})
    assert resp.status_code == 400
    assert "不存在" in resp.json()["detail"]
