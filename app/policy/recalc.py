"""Explicit batch recalculation of deadlines.

Rule edits never touch stored cases. A triage operator must create a
recalculation batch; each affected case is re-evaluated against the current
rules and its current exception list, and any change is recorded in
``deadline_history`` for audit.
"""

from __future__ import annotations

import sqlite3
import uuid

from ..timeutil import utcnow_iso
from .cases import get_case
from .engine import PolicyEngine


def list_history(conn: sqlite3.Connection, case_id: int) -> list[dict]:
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM deadline_history WHERE vulnerability_id = ? "
            "ORDER BY id ASC",
            (case_id,),
        ).fetchall()
    ]


def list_batches(conn: sqlite3.Connection) -> list[dict]:
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM recalc_batches ORDER BY id DESC"
        ).fetchall()
    ]


def recalculate(
    conn: sqlite3.Connection,
    *,
    reason: str = "",
    status_filter: str | None = None,
    vulnerability_ids: list[int] | None = None,
    include_terminal: bool = False,
) -> dict:
    engine = PolicyEngine(conn)
    to_version = engine.policy_version()
    rows = _select_cases(
        conn,
        status_filter=status_filter,
        vulnerability_ids=vulnerability_ids,
        include_terminal=include_terminal,
    )

    batch_uuid = str(uuid.uuid4())
    changed = 0
    changed_ids: list[int] = []
    now = utcnow_iso()

    for row in rows:
        case = dict(row)
        current_exc_ids = [
            int(item) for item in (case["exception_ids"] or "").split(",") if item
        ]
        evaluation = engine.evaluate(
            reachability=case["reachability"],
            asset_exposure=case["asset_exposure"],
            data_level=case["data_level"],
            anchor_at=case["discovered_at"],
            exception_ids=current_exc_ids,
        )
        if evaluation.due_at == case["due_at"]:
            continue

        rule_json, exc_json = PolicyEngine.dumps_snapshots(evaluation)
        conn.execute(
            """
            UPDATE vulnerabilities SET
                due_at = ?, base_days = ?, extension_days = ?,
                rule_id = ?, rule_name = ?, rule_version = ?,
                rule_snapshot = ?, exception_snapshot = ?,
                policy_version = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                evaluation.due_at,
                evaluation.base_days,
                evaluation.extension_days,
                evaluation.rule.rule_id,
                evaluation.rule.name,
                evaluation.rule.version,
                rule_json,
                exc_json,
                evaluation.policy_version,
                now,
                case["id"],
            ),
        )
        conn.execute(
            """
            INSERT INTO deadline_history (
                vulnerability_id, event_type, old_due_at, new_due_at,
                old_policy_version, new_policy_version, rule_name, reason,
                batch_id, created_at
            ) VALUES (?, 'recalculated', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case["id"],
                case["due_at"],
                evaluation.due_at,
                case["policy_version"],
                evaluation.policy_version,
                evaluation.rule.name,
                reason or "批量重算",
                batch_uuid,
                now,
            ),
        )
        changed += 1
        changed_ids.append(case["id"])

    conn.execute(
        """
        INSERT INTO recalc_batches (
            batch_uuid, reason, matched_count, changed_count,
            from_policy_version, to_policy_version, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            batch_uuid,
            reason,
            len(rows),
            changed,
            min((row["policy_version"] for row in rows), default=to_version),
            to_version,
            now,
        ),
    )

    return {
        "batch_id": batch_uuid,
        "reason": reason,
        "matched_count": len(rows),
        "changed_count": changed,
        "changed_vulnerability_ids": changed_ids,
        "policy_version": to_version,
        "cases": [get_case(conn, row["id"]) for row in rows],
    }


def _select_cases(
    conn: sqlite3.Connection,
    *,
    status_filter: str | None,
    vulnerability_ids: list[int] | None,
    include_terminal: bool,
) -> list[sqlite3.Row]:
    sql = "SELECT * FROM vulnerabilities WHERE 1 = 1"
    params: list = []
    if vulnerability_ids:
        placeholders = ",".join("?" for _ in vulnerability_ids)
        sql += f" AND id IN ({placeholders})"
        params.extend(vulnerability_ids)
    if status_filter:
        sql += " AND status = ?"
        params.append(status_filter)
    elif not include_terminal:
        sql += " AND status IN ('open', 'in_progress')"
    sql += " ORDER BY id ASC"
    return conn.execute(sql, params).fetchall()
