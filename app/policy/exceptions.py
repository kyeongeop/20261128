"""CRUD services for risk-acceptance exceptions."""

from __future__ import annotations

import sqlite3

from ..timeutil import parse_iso, utcnow_iso
from .service import bump_policy_version, validate_exception_payload


def list_exceptions(conn: sqlite3.Connection) -> list[dict]:
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM exceptions ORDER BY id DESC"
        ).fetchall()
    ]


def get_exception(conn: sqlite3.Connection, exception_id: int) -> dict | None:
    row = conn.execute(
        "SELECT * FROM exceptions WHERE id = ?", (exception_id,)
    ).fetchone()
    return dict(row) if row else None


def create_exception(conn: sqlite3.Connection, payload: dict) -> dict:
    data = validate_exception_payload(payload)
    cur = conn.execute(
        """
        INSERT INTO exceptions (
            title, reason, extension_days, status,
            effective_from, effective_to, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["title"],
            data.get("reason", ""),
            data["extension_days"],
            data.get("status", "active"),
            data["effective_from"],
            data["effective_to"],
            utcnow_iso(),
        ),
    )
    bump_policy_version(conn)
    return get_exception(conn, cur.lastrowid)  # type: ignore[arg-type]


def update_exception(
    conn: sqlite3.Connection, exception_id: int, payload: dict
) -> dict | None:
    existing = get_exception(conn, exception_id)
    if existing is None:
        return None
    data = validate_exception_payload(payload, partial=True)
    merged = {**existing, **data}
    if parse_iso(merged["effective_from"]) > parse_iso(merged["effective_to"]):
        raise ValueError("effective_from 不能晚于 effective_to")
    conn.execute(
        """
        UPDATE exceptions SET
            title = ?, reason = ?, extension_days = ?, status = ?,
            effective_from = ?, effective_to = ?
        WHERE id = ?
        """,
        (
            merged["title"],
            merged.get("reason", ""),
            merged["extension_days"],
            merged["status"],
            merged["effective_from"],
            merged["effective_to"],
            exception_id,
        ),
    )
    bump_policy_version(conn)
    return get_exception(conn, exception_id)


def delete_exception(conn: sqlite3.Connection, exception_id: int) -> bool:
    cur = conn.execute("DELETE FROM exceptions WHERE id = ?", (exception_id,))
    if cur.rowcount == 0:
        return False
    bump_policy_version(conn)
    return True
