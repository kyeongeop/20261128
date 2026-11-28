from __future__ import annotations

import pytest

from vuln_triage.suggester import recency_weight, suggest_owner

from .conftest import FIXED_NOW


def test_recency_weight_uses_half_life():
    assert recency_weight("2026-11-28T00:00:00Z", FIXED_NOW) == pytest.approx(1.0)
    ninety_days_old = recency_weight("2026-08-30T00:00:00Z", FIXED_NOW)
    assert ninety_days_old == pytest.approx(0.5, abs=0.01)


def test_suggests_maintainer_with_reason_and_alternatives(conn):
    result = suggest_owner(conn, "CVE-2026-1001", FIXED_NOW)

    assert result["source"] == "auto"
    assert result["manual_override"] is None
    # Alice has the most recent package maintenance and the deepest history.
    assert result["suggested_owner"] == "alice"
    assert len(result["alternatives"]) == 2
    assert [item["username"] for item in result["alternatives"]] == ["carol", "bob"]
    assert "payments-sdk" in result["reason"]

    alice = next(item for item in result["candidates"] if item["username"] == "alice")
    assert alice["score_breakdown"]["package_maintenance"] > 0
    assert alice["score_breakdown"]["team_match"] == 2.0
    assert alice["score_breakdown"]["bounce_penalty"] < 0
    assert any("bounce" in signal for signal in alice["signals"])


def test_bounce_penalty_penalises_ping_pong_owners(conn):
    result = suggest_owner(conn, "CVE-2026-1001", FIXED_NOW)
    scores = {item["username"]: item["score_breakdown"] for item in result["candidates"]}

    # Six hand-offs happened across the duplicate family; Alice and Carol
    # each participated in 5 of them (10 penalty points).
    assert scores["alice"]["bounce_penalty"] == -10.0
    assert scores["carol"]["bounce_penalty"] == -10.0
    # Dave never touched this dedup family, so no penalty.
    assert scores["dave"]["bounce_penalty"] == 0.0


def test_inactive_people_are_never_suggested_but_history_remains(conn):
    result = suggest_owner(conn, "CVE-2026-1001", FIXED_NOW)
    usernames = [item["username"] for item in result["candidates"]]

    # Frank is inactive despite having maintained payments-sdk in 2025.
    assert "frank" not in usernames
    stored = conn.execute(
        "SELECT COUNT(*) AS n FROM maintenance_events m"
        " JOIN people p ON p.id = m.person_id WHERE p.username = 'frank'"
    ).fetchone()
    assert stored["n"] == 1


def test_repository_only_case_uses_repo_team_signals(conn):
    result = suggest_owner(conn, "CVE-2026-9001", FIXED_NOW)

    # Unknown package: package maintenance is zero for everyone, but the
    # payments-core repository and its team still provide signals.
    assert result["suggested_owner"] in {"alice", "carol"}
    top = result["candidates"][0]
    assert top["score_breakdown"]["package_maintenance"] == 0.0
    assert top["score_breakdown"]["repo_maintenance"] > 0 or top["score_breakdown"]["team_match"] > 0


def test_unknown_vulnerability_raises(conn):
    with pytest.raises(KeyError):
        suggest_owner(conn, "CVE-DOES-NOT-EXIST", FIXED_NOW)
