"""防泄漏测试：原始内部标识不得出现在脱敏导出中（例外白名单除外）。"""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

# 允许出现在导出中的明文（均由上下文例外显式放行）。
ALLOWLIST = (
    "analyst@ext.example.com",
    "forensics@ext.example.com",
    "status-announce-01.internal",
)

SECRETS = (
    "db-primary-01.internal",
    "web-gateway-02.corp",
    "order-svc-07.intra",
    "alice.wang@corp.internal",
    "bob.li@corp.internal",
    "sre-oncall@corp.internal",
    "vendor.ops@vendor.example.net",
    "ak_live_9f3c2a7b1d4e5f60718293a4b5c6d7e8",
    "ak_live_deadbeefdeadbeefdeadbeefdeadbeef",
    "eyJhbGciOiJIUzI1NiJ9",
    "dGhpcyBpcyBhIHZlcnkgbG9uZyBzZWNyZXQgdG9rZW4=",
    "5f4dcc3b5aa765d61d8327deb882cf995f4dcc3b",
    "0123456789abcdef0123456789abcdef01234567",
)


def test_no_internal_secret_leaks_into_export(
    client: TestClient, created_incident: dict
) -> None:
    incident_id = created_incident["incident_id"]
    export = client.post(f"/incidents/{incident_id}/exports")
    assert export.status_code == 201
    serialized = json.dumps(
        export.json()["redacted_payload"], ensure_ascii=False
    )
    for secret in SECRETS:
        assert secret not in serialized, f"泄漏未脱敏内容: {secret}"

    # 白名单例外必须保留，证明例外机制真正生效。
    for allowed in ALLOWLIST:
        assert allowed in serialized, f"上下文例外被错误脱敏: {allowed}"


def test_report_counts_match_placeholder_occurrences(
    client: TestClient, created_incident: dict
) -> None:
    incident_id = created_incident["incident_id"]
    preview = client.get(
        f"/incidents/{incident_id}/redaction-preview"
    ).json()
    report = preview["report"]
    assert report["total_replacements"] == sum(
        stat["replacements"] for stat in report["rule_stats"]
    )
    assert report["total_exceptions"] == sum(
        stat["exceptions"] for stat in report["rule_stats"]
    )
    # 两个外部联系人邮箱 + 一个公开主机名引用。
    assert report["total_exceptions"] == 3
