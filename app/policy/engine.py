"""Rule evaluation for the configurable fix-deadline policy.

The engine is a pure function over a SQLite connection and a case's
dimensions. It never mutates data, which lets the same logic back case
creation, explicit preview and batch recalculation.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field

from ..enums import ExceptionStatus
from ..timeutil import due_from_anchor, parse_iso, utcnow, utcnow_iso

FALLBACK_DAYS = 7
FALLBACK_NAME = "builtin-seven-day-fallback"


@dataclass(frozen=True)
class MatchedRule:
    rule_id: int | None
    name: str
    description: str
    version: int
    priority: int
    days: int
    reachability: str | None
    asset_exposure: str | None
    data_level: str | None


@dataclass(frozen=True)
class MatchedException:
    exception_id: int
    title: str
    extension_days: int
    status: str
    effective_from: str
    effective_to: str


@dataclass(frozen=True)
class DeadlineEvaluation:
    rule: MatchedRule
    exceptions: tuple[MatchedException, ...]
    base_days: int
    extension_days: int
    total_days: int
    anchor_at: str
    due_at: str
    policy_version: int
    rule_snapshot: dict = field(default_factory=dict)
    exception_snapshot: list[dict] = field(default_factory=list)

    def to_response(self) -> dict:
        data = asdict(self)
        data["rule"] = asdict(self.rule)
        data["exceptions"] = [asdict(item) for item in self.exceptions]
        data["exception_ids"] = [item.exception_id for item in self.exceptions]
        return data


class PolicyEngine:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def policy_version(self) -> int:
        row = self.conn.execute(
            "SELECT policy_version FROM policy_meta WHERE id = 1"
        ).fetchone()
        return int(row["policy_version"]) if row else 1

    def evaluate(
        self,
        *,
        reachability: str,
        asset_exposure: str,
        data_level: str,
        anchor_at: str,
        exception_ids: list[int] | None = None,
        at: str | None = None,
    ) -> DeadlineEvaluation:
        rule_row = self._match_rule(reachability, asset_exposure, data_level)
        rule = self._to_matched_rule(rule_row)

        moment = parse_iso(at) if at else utcnow()
        exceptions = tuple(
            self._load_exception(exc_id, moment)
            for exc_id in (exception_ids or [])
        )
        extension = sum(item.extension_days for item in exceptions)
        total_days = rule.days + extension

        return DeadlineEvaluation(
            rule=rule,
            exceptions=exceptions,
            base_days=rule.days,
            extension_days=extension,
            total_days=total_days,
            anchor_at=anchor_at,
            due_at=due_from_anchor(anchor_at, total_days),
            policy_version=self.policy_version(),
            rule_snapshot=self._rule_snapshot(rule_row),
            exception_snapshot=[asdict(item) for item in exceptions],
        )

    def _match_rule(
        self, reachability: str, asset_exposure: str, data_level: str
    ) -> sqlite3.Row | None:
        rows = self.conn.execute(
            """
            SELECT * FROM deadline_rules
            WHERE active = 1
              AND (reachability IS NULL OR reachability = ?)
              AND (asset_exposure IS NULL OR asset_exposure = ?)
              AND (data_level IS NULL OR data_level = ?)
            ORDER BY priority ASC, id ASC
            """,
            (reachability, asset_exposure, data_level),
        ).fetchall()
        return rows[0] if rows else None

    @staticmethod
    def _to_matched_rule(row: sqlite3.Row | None) -> MatchedRule:
        if row is None:
            return MatchedRule(
                rule_id=None,
                name=FALLBACK_NAME,
                description="数据库无可用规则时的内置七天兜底",
                version=1,
                priority=10**9,
                days=FALLBACK_DAYS,
                reachability=None,
                asset_exposure=None,
                data_level=None,
            )
        return MatchedRule(
            rule_id=row["id"],
            name=row["name"],
            description=row["description"],
            version=row["version"],
            priority=row["priority"],
            days=row["days"],
            reachability=row["reachability"],
            asset_exposure=row["asset_exposure"],
            data_level=row["data_level"],
        )

    @staticmethod
    def _rule_snapshot(row: sqlite3.Row | None) -> dict:
        if row is None:
            return {
                "name": FALLBACK_NAME,
                "days": FALLBACK_DAYS,
                "wildcard": True,
                "captured_at": utcnow_iso(),
            }
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "reachability": row["reachability"],
            "asset_exposure": row["asset_exposure"],
            "data_level": row["data_level"],
            "days": row["days"],
            "priority": row["priority"],
            "version": row["version"],
            "captured_at": utcnow_iso(),
        }

    def _load_exception(self, exception_id: int, moment) -> MatchedException:
        row = self.conn.execute(
            "SELECT * FROM exceptions WHERE id = ?", (exception_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"例外 {exception_id} 不存在")
        if row["status"] != ExceptionStatus.ACTIVE.value:
            raise ValueError(f"例外 {exception_id} 状态为 {row['status']}，不可用于延期")
        if not (
            parse_iso(row["effective_from"])
            <= moment
            <= parse_iso(row["effective_to"])
        ):
            raise ValueError(f"例外 {exception_id} 不在生效时间窗内")
        return MatchedException(
            exception_id=row["id"],
            title=row["title"],
            extension_days=row["extension_days"],
            status=row["status"],
            effective_from=row["effective_from"],
            effective_to=row["effective_to"],
        )

    @staticmethod
    def dumps_snapshots(evaluation: DeadlineEvaluation) -> tuple[str, str]:
        return (
            json.dumps(evaluation.rule_snapshot, ensure_ascii=False),
            json.dumps(evaluation.exception_snapshot, ensure_ascii=False),
        )
