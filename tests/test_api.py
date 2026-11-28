"""FastAPI 集成测试：规则管理、脱敏预览、导出确定性。"""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_default_rules_seeded(client: TestClient) -> None:
    assert client.get("/health").json() == {"status": "ok"}
    rules = client.get("/rules").json()
    rule_ids = {rule["id"] for rule in rules}
    assert "rule-field-api-key" in rule_ids
    assert "rule-regex-email" in rule_ids
    assert "rule-regex-hostname" in rule_ids
    assert "rule-regex-bearer-token" in rule_ids


def test_create_and_list_incident(
    client: TestClient, created_incident: dict
) -> None:
    listed = client.get("/incidents").json()
    assert len(listed) == 1
    assert listed[0]["incident_id"] == created_incident["incident_id"]

    raw = client.get(f"/incidents/{created_incident['incident_id']}/raw").json()
    assert raw["payload"]["api_key"].startswith("ak_live_")


def test_preview_redacts_internal_identifiers(
    client: TestClient, created_incident: dict
) -> None:
    incident_id = created_incident["incident_id"]
    response = client.get(f"/incidents/{incident_id}/redaction-preview")
    assert response.status_code == 200
    body = response.json()

    payload = body["redacted_payload"]
    report = body["report"]
    serialized = str(payload)

    # 内部主机名、邮箱、令牌均不应出现在脱敏结果中。
    assert "db-primary-01.internal" not in serialized
    assert "web-gateway-02.corp" not in serialized
    assert "order-svc-07.intra" not in serialized
    assert "alice.wang@corp.internal" not in serialized
    assert "ak_live_9f3c2a7b1d4e5f60718293a4b5c6d7e8" not in serialized
    assert "Bearer " not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized

    # 字段级规则替换 api_key。
    assert payload["api_key"].startswith("[TOKEN-")
    # 外部联系人例外：ext.example.com 保留，其它供应商邮箱被替换。
    first_event = payload["events"][0]
    assert "analyst@ext.example.com" in first_event["external_contacts"]
    assert "forensics@ext.example.com" in payload["events"][1][
        "external_contacts"
    ]
    assert "vendor.ops@vendor.example.net" not in str(
        first_event["external_contacts"]
    )
    # 上下文例外样例被记录。
    assert report["total_exceptions"] >= 2
    assert report["total_replacements"] > 0
    assert {stat["rule_id"] for stat in report["rule_stats"]}


def test_repeated_exports_are_identical(
    client: TestClient, created_incident: dict
) -> None:
    incident_id = created_incident["incident_id"]
    first = client.post(f"/incidents/{incident_id}/exports")
    second = client.post(f"/incidents/{incident_id}/exports")
    assert first.status_code == second.status_code == 201

    first_body = first.json()
    second_body = second.json()
    assert first_body["content_hash"] == second_body["content_hash"]
    assert first_body["redacted_payload"] == second_body["redacted_payload"]
    assert first_body["report"] == second_body["report"]

    summaries = client.get(f"/incidents/{incident_id}/exports").json()
    assert [item["content_hash"] for item in summaries] == [
        first_body["content_hash"],
        second_body["content_hash"],
    ]
    fetched = client.get(
        f"/incidents/{incident_id}/exports/{first_body['export_id']}"
    ).json()
    assert fetched["content_hash"] == first_body["content_hash"]


def test_preview_unknown_incident_returns_404(client: TestClient) -> None:
    assert client.get("/incidents/NOPE/redaction-preview").status_code == 404
    assert client.post("/incidents/NOPE/exports").status_code == 404


def test_create_rule_and_invalid_regex_rejected(client: TestClient) -> None:
    valid = {
        "id": "rule-custom-ip",
        "name": "自定义内网 IP",
        "rule_type": "regex",
        "pattern": r"10\\.\\d+\\.\\d+\\.\\d+",
        "replacement_label": "IP",
        "priority": 60,
        "exceptions": [],
    }
    created = client.post("/rules", json=valid)
    assert created.status_code == 201, created.text

    bad = {**valid, "id": "rule-bad", "pattern": "([0-9"}
    assert client.post("/rules", json=bad).status_code == 422

    deleted = client.delete("/rules/rule-custom-ip")
    assert deleted.status_code == 204
    assert client.delete("/rules/rule-custom-ip").status_code == 404


def test_new_rule_takes_effect_in_next_preview(
    client: TestClient, created_incident: dict
) -> None:
    incident_id = created_incident["incident_id"]
    response = client.post(
        "/rules",
        json={
            "id": "rule-timestamp",
            "name": "时间戳字段脱敏",
            "rule_type": "field",
            "pattern": "events.*.timestamp",
            "replacement_label": "TIME",
            "priority": 5,
            "exceptions": [],
        },
    )
    assert response.status_code == 201
    preview = client.get(
        f"/incidents/{incident_id}/redaction-preview"
    ).json()
    assert preview["redacted_payload"]["events"][0]["timestamp"] == "[TIME-001]"
