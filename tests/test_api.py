from __future__ import annotations


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_suggestion_endpoint_returns_reasoning(client):
    response = client.get("/vulnerabilities/CVE-2026-1001/suggestion")
    assert response.status_code == 200
    body = response.json()
    assert body["suggested_owner"] == "alice"
    assert body["source"] == "auto"
    assert body["manual_override"] is None
    assert len(body["alternatives"]) == 2
    assert all("score_breakdown" in candidate for candidate in body["candidates"])


def test_suggestion_unknown_case_returns_404(client):
    response = client.get("/vulnerabilities/NOPE/suggestion")
    assert response.status_code == 404


def test_override_then_import_keeps_human_owner(client):
    put = client.put(
        "/vulnerabilities/CVE-2026-1002/owner",
        json={"owner": "carol", "reason": "Carol is driving the fix", "set_by": "lead"},
    )
    assert put.status_code == 200
    pinned = put.json()
    assert pinned["owner"] == "carol"
    assert pinned["set_by"] == "lead"

    suggestion = client.get("/vulnerabilities/CVE-2026-1002/suggestion").json()
    assert suggestion["source"] == "manual_override"
    assert suggestion["suggested_owner"] == "carol"
    assert suggestion["manual_override"]["owner"] == "carol"

    imported = client.post(
        "/imports",
        json=[
            {
                "external_key": "CVE-2026-1002",
                "title": "Feed tries to move the case back",
                "package_name": "payments-sdk",
                "repository_name": "payments-core",
                "dedup_key": "DUP-PAY-SDK-DESER",
                "status": "open",
                "current_owner": "alice",
                "updated_at": "2026-11-28T12:00:00Z",
            }
        ],
    )
    assert imported.status_code == 200
    assert imported.json()["overrides_preserved"] == 1

    after = client.get("/vulnerabilities/CVE-2026-1002/suggestion").json()
    assert after["suggested_owner"] == "carol"


def test_override_rejects_inactive_or_unknown_owner(client):
    response = client.put(
        "/vulnerabilities/CVE-2026-1001/owner",
        json={"owner": "frank", "set_by": "lead"},
    )
    assert response.status_code == 400


def test_delete_override_returns_to_auto_suggestion(client):
    client.put(
        "/vulnerabilities/CVE-2026-1002/owner",
        json={"owner": "carol", "set_by": "lead"},
    )
    deleted = client.delete("/vulnerabilities/CVE-2026-1002/owner")
    assert deleted.status_code == 200
    assert deleted.json() == {"removed": True}

    suggestion = client.get("/vulnerabilities/CVE-2026-1002/suggestion").json()
    assert suggestion["source"] == "auto"
    assert suggestion["manual_override"] is None
