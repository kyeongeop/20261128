"""CRUD services for deadline rules and exceptions.

Every successful mutation bumps the global ``policy_version``. Existing
vulnerability cases keep the version captured at creation time and are not
touched here; they only change through an explicit recalculation batch.
"""

from __future__ import annotations

import sqlite3

from ..enums import ENUM_BY_DIMENSION, ExceptionStatus
from ..timeutil import parse_iso, utcnow_iso


def bump_policy_version(conn: sqlite3.Connection) -> int:
    conn.execute(
        "UPDATE policy_meta SET policy_version = policy_version + 1, "
        "updated_at = ? WHERE id = 1",
        (utcnow_iso(),),
    )
    row = conn.execute(
        "SELECT policy_version FROM policy_meta WHERE id = 1"
    ).fetchone()
    return int(row["policy_version"])


def validate_dimension(field: str, value: str | None) -> None:
    if value is None:
        return
    allowed = {member.value for member in ENUM_BY_DIMENSION[field]}
    if value not in allowed:
        raise ValueError(f"{field} 取值必须是 {sorted(allowed)} 之一，收到 {value!r}")


def validate_rule_payload(
    payload: dict, *, partial: bool = False
) -> dict:
    data = dict(payload)
    for field_name in ("reachability", "asset_exposure", "data_level"):
        if partial and field_name not in data:
            continue
        validate_dimension(field_name, data.get(field_name))
    days_key = "days"
    if days_key in data:
        if not isinstance(data[days_key], int) or isinstance(data[days_key], bool):
            raise ValueError("days 必须是非负整数")
        if data[days_key] < 0:
            raise ValueError("days 不能为负数")
    if "priority" in data and (
        not isinstance(data["priority"], int)
        or isinstance(data["priority"], bool)
    ):
        raise ValueError("priority 必须是整数")
    if not partial and not data.get("name"):
        raise ValueError("name 不能为空")
    return data


def list_rules(conn: sqlite3.Connection, include_inactive: bool = True) -> list[dict]:
    sql = "SELECT * FROM deadline_rules"
    if not include_inactive:
        sql += " WHERE active = 1"
    sql += " ORDER BY priority ASC, id ASC"
    return [dict(row) for row in conn.execute(sql).fetchall()]


def get_rule(conn: sqlite3.Connection, rule_id: int) -> dict | None:
    row = conn.execute(
        "SELECT * FROM deadline_rules WHERE id = ?", (rule_id,)
    ).fetchone()
    return dict(row) if row else None


def create_rule(conn: sqlite3.Connection, payload: dict) -> dict:
    data = validate_rule_payload(payload)
    now = utcnow_iso()
    cur = conn.execute(
        """
        INSERT INTO deadline_rules (
            name, description, reachability, asset_exposure, data_level,
            days, priority, active, version, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
        """,
        (
            data["name"],
            data.get("description", ""),
            data.get("reachability"),
            data.get("asset_exposure"),
            data.get("data_level"),
            data["days"],
            data.get("priority", 100),
            now,
            now,
        ),
    )
    bump_policy_version(conn)
    return get_rule(conn, cur.lastrowid)  # type: ignore[arg-type]


def update_rule(conn: sqlite3.Connection, rule_id: int, payload: dict) -> dict | None:
    existing = get_rule(conn, rule_id)
    if existing is None:
        return None
    data = validate_rule_payload(payload, partial=True)
    merged = {**existing, **data}
    conn.execute(
        """
        UPDATE deadline_rules SET
            name = ?, description = ?, reachability = ?, asset_exposure = ?,
            data_level = ?, days = ?, priority = ?, active = ?,
            version = version + 1, updated_at = ?
        WHERE id = ?
        """,
        (
            merged["name"],
            merged.get("description", ""),
            merged.get("reachability"),
            merged.get("asset_exposure"),
            merged.get("data_level"),
            merged["days"],
            merged["priority"],
            1 if merged["active"] else 0,
            utcnow_iso(),
            rule_id,
        ),
    )
    bump_policy_version(conn)
    return get_rule(conn, rule_id)


def delete_rule(conn: sqlite3.Connection, rule_id: int) -> bool:
    cur = conn.execute("DELETE FROM deadline_rules WHERE id = ?", (rule_id,))
    if cur.rowcount == 0:
        return False
    bump_policy_version(conn)
    return True


def validate_exception_payload(payload: dict, *, partial: bool = False) -> dict:
    data = dict(payload)
    if "extension_days" in data:
        if not isinstance(data["extension_days"], int) or isinstance(
            data["extension_days"], bool
        ):
            raise ValueError("extension_days 必须是非负整数")
        if data["extension_days"] < 0:
            raise ValueError("extension_days 不能为负数")
    if "status" in data and data["status"] not in {
        item.value for item in ExceptionStatus
    }:
        raise ValueError("status 取值非法")
    for key in ("effective_from", "effective_to"):
        if key in data:
            parse_iso(data[key])
    if not partial:
        parse_iso(data["effective_from"])
        parse_iso(data["effective_to"])
        if parse_iso(data["effective_from"]) > parse_iso(data["effective_to"]):
            raise ValueError("effective_from 不能晚于 effective_to")
        if not data.get("title"):
            raise ValueError("title 不能为空")
    return data
