"""Unit tests for the policy engine matching and exception logic."""

from __future__ import annotations

import pytest

from app.db import init_db, session
from app.policy.engine import FALLBACK_NAME, PolicyEngine
from app.policy.exceptions import create_exception
from app.policy.service import create_rule
from app.timeutil import parse_iso

ANCHOR = "2026-11-01T00:00:00Z"


def test_strictest_rule_wins_by_priority(tmp_path):
    init_db(str(tmp_path / "t.db"))
    with session(str(tmp_path / "t.db")) as conn:
        result = PolicyEngine(conn).evaluate(
            reachability="internet",
            asset_exposure="public",
            data_level="high",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == "critical-internet-high"
        assert result.base_days == 7
        assert result.due_at == "2026-11-08T00:00:00Z"


def test_wildcard_dimensions_match_lower_priority_rules(tmp_path):
    init_db(str(tmp_path / "t.db"))
    with session(str(tmp_path / "t.db")) as conn:
        result = PolicyEngine(conn).evaluate(
            reachability="internal",
            asset_exposure="restricted",
            data_level="medium",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == "internal-sensitive"
        assert result.base_days == 30


def test_isolated_rule_and_calendar_day_addition(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    with session(path) as conn:
        result = PolicyEngine(conn).evaluate(
            reachability="isolated",
            asset_exposure="isolated",
            data_level="low",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == "isolated"
        assert result.base_days == 45
        assert result.due_at == "2026-12-16T00:00:00Z"


def test_low_data_rule_when_higher_priority_rules_inactive(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    with session(path) as conn:
        conn.execute(
            "UPDATE deadline_rules SET active = 0 WHERE name IN "
            "('internet-any', 'internal-sensitive', 'isolated')"
        )
        result = PolicyEngine(conn).evaluate(
            reachability="internal",
            asset_exposure="restricted",
            data_level="low",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == "low-data"
        assert result.base_days == 60


def test_active_exception_extends_deadline_and_is_snapshotted(tmp_path):
    init_db(str(tmp_path / "t.db"))
    with session(str(tmp_path / "t.db")) as conn:
        exc = create_exception(
            conn,
            {
                "title": "变更冻结期",
                "extension_days": 14,
                "effective_from": "2026-10-01T00:00:00Z",
                "effective_to": "2026-12-31T00:00:00Z",
            },
        )
        result = PolicyEngine(conn).evaluate(
            reachability="internet",
            asset_exposure="public",
            data_level="high",
            anchor_at=ANCHOR,
            exception_ids=[exc["id"]],
        )
        assert result.base_days == 7
        assert result.extension_days == 14
        assert result.total_days == 21
        assert result.due_at == "2026-11-22T00:00:00Z"
        assert result.exceptions[0].title == "变更冻结期"
        assert result.exception_snapshot[0]["extension_days"] == 14


def test_exception_outside_window_rejected(tmp_path):
    init_db(str(tmp_path / "t.db"))
    with session(str(tmp_path / "t.db")) as conn:
        exc = create_exception(
            conn,
            {
                "title": "历史窗口",
                "extension_days": 5,
                "effective_from": "2025-01-01T00:00:00Z",
                "effective_to": "2025-02-01T00:00:00Z",
            },
        )
        with pytest.raises(ValueError, match="不在生效时间窗"):
            PolicyEngine(conn).evaluate(
                reachability="internal",
                asset_exposure="restricted",
                data_level="low",
                anchor_at=ANCHOR,
                exception_ids=[exc["id"]],
            )


def test_revoked_exception_rejected(tmp_path):
    init_db(str(tmp_path / "t.db"))
    with session(str(tmp_path / "t.db")) as conn:
        exc = create_exception(
            conn,
            {
                "title": "已撤销",
                "extension_days": 5,
                "effective_from": "2026-01-01T00:00:00Z",
                "effective_to": "2027-01-01T00:00:00Z",
            },
        )
        conn.execute(
            "UPDATE exceptions SET status = 'revoked' WHERE id = ?", (exc["id"],)
        )
        with pytest.raises(ValueError, match="不可用于延期"):
            PolicyEngine(conn).evaluate(
                reachability="internal",
                asset_exposure="restricted",
                data_level="low",
                anchor_at=ANCHOR,
                exception_ids=[exc["id"]],
            )


def test_builtin_fallback_when_no_rule_matches(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    with session(path) as conn:
        conn.execute("UPDATE deadline_rules SET active = 0")
        result = PolicyEngine(conn).evaluate(
            reachability="internet",
            asset_exposure="public",
            data_level="high",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == FALLBACK_NAME
        assert result.base_days == 7


def test_new_rule_with_higher_priority_is_selected(tmp_path):
    path = str(tmp_path / "t.db")
    init_db(path)
    with session(path) as conn:
        create_rule(
            conn,
            {
                "name": "emergency-24h",
                "description": "紧急规则",
                "reachability": "internet",
                "asset_exposure": "public",
                "data_level": "high",
                "days": 1,
                "priority": 1,
            },
        )
        result = PolicyEngine(conn).evaluate(
            reachability="internet",
            asset_exposure="public",
            data_level="high",
            anchor_at=ANCHOR,
        )
        assert result.rule.name == "emergency-24h"
        assert result.due_at == "2026-11-02T00:00:00Z"
        assert parse_iso(result.due_at) > parse_iso(ANCHOR)
