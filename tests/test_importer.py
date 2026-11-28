from __future__ import annotations

from vuln_triage.importer import import_vulnerabilities
from vuln_triage.overrides import clear_override, set_override


def _record(external_key: str, owner: str | None, updated_at: str) -> dict:
    return {
        "external_key": external_key,
        "title": "Updated title",
        "package_name": "payments-sdk",
        "repository_name": "payments-core",
        "dedup_key": "DUP-PAY-SDK-DESER",
        "status": "open",
        "current_owner": owner,
        "updated_at": updated_at,
    }


def test_import_is_idempotent_and_appends_assignment_history(conn):
    first = import_vulnerabilities(conn, [_record("CVE-2026-1001", "alice", "2026-11-28T01:00:00Z")])
    assert first == {"inserted": 0, "updated": 1, "overrides_preserved": 0}

    second = import_vulnerabilities(conn, [_record("CVE-2026-1001", "carol", "2026-11-28T02:00:00Z")])
    assert second["updated"] == 1
    assert second["overrides_preserved"] == 0

    row = conn.execute(
        "SELECT COUNT(*) AS n FROM vulnerabilities WHERE external_key = 'CVE-2026-1001'"
    ).fetchone()
    assert row["n"] == 1
    owner = conn.execute(
        "SELECT current_owner FROM vulnerabilities WHERE external_key = 'CVE-2026-1001'"
    ).fetchone()
    assert owner["current_owner"] == "carol"


def test_manual_override_survives_repeated_imports(conn):
    set_override(
        conn,
        "CVE-2026-1002",
        "carol",
        reason="Alice is on leave; Carol owns the fix",
        set_by="security-lead",
    )

    result = import_vulnerabilities(
        conn,
        [_record("CVE-2026-1002", "alice", "2026-11-28T03:00:00Z")],
    )
    assert result["overrides_preserved"] == 1

    row = conn.execute(
        "SELECT current_owner FROM vulnerabilities WHERE external_key = 'CVE-2026-1002'"
    ).fetchone()
    # The feed asked for alice again, but the human pin to carol wins.
    assert row["current_owner"] == "carol"

    import_vulnerabilities(
        conn,
        [_record("CVE-2026-1002", "bob", "2026-11-28T04:00:00Z")],
    )
    row = conn.execute(
        "SELECT current_owner FROM vulnerabilities WHERE external_key = 'CVE-2026-1002'"
    ).fetchone()
    assert row["current_owner"] == "carol"


def test_clearing_override_allows_feed_owner_again(conn):
    set_override(conn, "CVE-2026-1002", "carol", reason="temporary", set_by="lead")
    assert clear_override(conn, "CVE-2026-1002") is True

    import_vulnerabilities(
        conn,
        [_record("CVE-2026-1002", "alice", "2026-11-28T05:00:00Z")],
    )
    row = conn.execute(
        "SELECT current_owner FROM vulnerabilities WHERE external_key = 'CVE-2026-1002'"
    ).fetchone()
    assert row["current_owner"] == "alice"


def test_new_records_are_inserted_and_counted(conn):
    result = import_vulnerabilities(
        conn,
        [
            {
                "external_key": "CVE-2026-9999",
                "title": "Brand new import",
                "package_name": "billing-lib",
                "repository_name": "payments-core",
                "dedup_key": "DUP-BILLING-NEW",
                "status": "open",
                "current_owner": "carol",
                "updated_at": "2026-11-28T06:00:00Z",
            }
        ],
    )
    assert result["inserted"] == 1
    history = conn.execute(
        "SELECT assignee, source FROM assignments a"
        " JOIN vulnerabilities v ON v.id = a.vulnerability_id"
        " WHERE v.external_key = 'CVE-2026-9999'"
    ).fetchall()
    assert len(history) == 1
    assert history[0]["assignee"] == "carol"
    assert history[0]["source"] == "import"
