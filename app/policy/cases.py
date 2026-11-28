"""Vulnerability case lifecycle and explicit deadline recalculation."""

from __future__ import annotations

import json
import sqlite3

from ..enums import VulnStatus
from ..timeutil import utcnow_iso
from .engine import DeadlineEvaluation, PolicyEngine

NON_TERMINAL_STATUSES = (VulnStatus.OPEN.value, VulnStatus.IN_PROGRESS.value)


def serialize_case(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["rule_snapshot"] = json.loads(data["rule_snapshot"])
    data["exception_snapshot"] = json.loads(data["exception_snapshot"])
    ids = [int(item) for item in data.pop("exception_ids").split(",") if item]
    data["exception_ids"] = ids
    data["matched_rule"] = {
        "rule_id": row["rule_id"],
        "name": row["rule_name"],
        "version": row["rule_version"],
        "days": row["base_days"],
        "snapshot": data["rule_snapshot"],
    }
    data["extension_days"] = row["extension_days"]
    return data


def list_cases(
    conn: sqlite3.Connection, status: str | None = None
) -> list[dict]:
    sql = "SELECT * FROM vulnerabilities"
    params: tuple = ()
    if status:
        sql += " WHERE status = ?"
        params = (status,)
    sql += " ORDER BY id DESC"
    return [serialize_case(row) for row in conn.execute(sql, params).fetchall()]


def get_case(conn: sqlite3.Connection, case_id: int) -> dict | None:
    row = conn.execute(
        "SELECT * FROM vulnerabilities WHERE id = ?", (case_id,)
    ).fetchone()
    return serialize_case(row) if row else None


def _persist_case(
    conn: sqlite3.Connection, payload: dict, evaluation: DeadlineEvaluation
) -> int:
    now = utcnow_iso()
    rule_json, exc_json = PolicyEngine.dumps_snapshots(evaluation)
    cur = conn.execute(
        """
        INSERT INTO vulnerabilities (
            external_id, title, severity, reachability, asset_exposure,
            data_level, status, discovered_at, due_at, base_days,
            extension_days, rule_id, rule_name, rule_version, rule_snapshot,
            exception_ids, exception_snapshot, policy_version,
            created_at, updated_at
        ) VALUES (
            :external_id, :title, :severity, :reachability, :asset_exposure,
            :data_level, :status, :discovered_at, :due_at, :base_days,
            :extension_days, :rule_id, :rule_name, :rule_version, :rule_snapshot,
            :exception_ids, :exception_snapshot, :policy_version, :now, :now
        )
        """,
        {
            "external_id": payload["external_id"],
            "title": payload["title"],
            "severity": payload.get("severity"),
            "reachability": payload["reachability"],
            "asset_exposure": payload["asset_exposure"],
            "data_level": payload["data_level"],
            "status": payload.get("status", VulnStatus.OPEN.value),
            "discovered_at": payload["discovered_at"],
            "due_at": evaluation.due_at,
            "base_days": evaluation.base_days,
            "extension_days": evaluation.extension_days,
            "rule_id": evaluation.rule.rule_id,
            "rule_name": evaluation.rule.name,
            "rule_version": evaluation.rule.version,
            "rule_snapshot": rule_json,
            "exception_ids": ",".join(
                str(item.exception_id) for item in evaluation.exceptions
            ),
            "exception_snapshot": exc_json,
            "policy_version": evaluation.policy_version,
            "now": now,
        },
    )
    case_id = int(cur.lastrowid)
    conn.execute(
        """
        INSERT INTO deadline_history (
            vulnerability_id, event_type, old_due_at, new_due_at,
            old_policy_version, new_policy_version, rule_name, reason,
            batch_id, created_at
        ) VALUES (?, 'created', NULL, ?, NULL, ?, ?, ?, NULL, ?)
        """,
        (
            case_id,
            evaluation.due_at,
            evaluation.policy_version,
            evaluation.rule.name,
            "案件创建时按当前策略计算",
            now,
        ),
    )
    return case_id


def create_case(conn: sqlite3.Connection, payload: dict) -> dict:
    engine = PolicyEngine(conn)
    evaluation = engine.evaluate(
        reachability=payload["reachability"],
        asset_exposure=payload["asset_exposure"],
        data_level=payload["data_level"],
        anchor_at=payload["discovered_at"],
        exception_ids=payload.get("exception_ids"),
    )
    case_id = _persist_case(conn, payload, evaluation)
    return get_case(conn, case_id)  # type: ignore[return-value]
