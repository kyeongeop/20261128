"""Manual owner overrides that survive subsequent data imports."""

from __future__ import annotations

import sqlite3

from .database import session
from .importer import now_iso


def set_override(
    conn: sqlite3.Connection,
    external_key: str,
    owner: str,
    *,
    reason: str | None,
    set_by: str,
) -> dict:
    """Pin an owner for a case and record the decision in the audit trail."""
    with session(conn):
        vuln = conn.execute(
            "SELECT id, current_owner FROM vulnerabilities WHERE external_key = ?",
            (external_key,),
        ).fetchone()
        if vuln is None:
            raise KeyError(external_key)
        person = conn.execute(
            "SELECT username FROM people WHERE username = ? AND active = 1",
            (owner,),
        ).fetchone()
        if person is None:
            raise ValueError(f"unknown or inactive owner: {owner}")

        timestamp = now_iso()
        conn.execute(
            "INSERT INTO owner_overrides(vulnerability_id, owner, reason, set_by, set_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(vulnerability_id) DO UPDATE SET"
            " owner = excluded.owner, reason = excluded.reason,"
            " set_by = excluded.set_by, set_at = excluded.set_at",
            (vuln["id"], owner, reason, set_by, timestamp),
        )
        conn.execute(
            "UPDATE vulnerabilities SET current_owner = ?, updated_at = ? WHERE id = ?",
            (owner, timestamp, vuln["id"]),
        )
        if owner != vuln["current_owner"]:
            conn.execute(
                "INSERT INTO assignments(vulnerability_id, assignee, assigned_at, source)"
                " VALUES (?, ?, ?, 'manual_override')",
                (vuln["id"], owner, timestamp),
            )
    return get_override(conn, external_key)


def get_override(conn: sqlite3.Connection, external_key: str) -> dict | None:
    row = conn.execute(
        "SELECT o.owner, o.reason, o.set_by, o.set_at"
        " FROM owner_overrides o JOIN vulnerabilities v ON v.id = o.vulnerability_id"
        " WHERE v.external_key = ?",
        (external_key,),
    ).fetchone()
    return dict(row) if row else None


def clear_override(conn: sqlite3.Connection, external_key: str) -> bool:
    """Release a pin; automatic suggestions apply again on the next call."""
    with session(conn):
        vuln = conn.execute(
            "SELECT id FROM vulnerabilities WHERE external_key = ?",
            (external_key,),
        ).fetchone()
        if vuln is None:
            raise KeyError(external_key)
        cursor = conn.execute(
            "DELETE FROM owner_overrides WHERE vulnerability_id = ?", (vuln["id"],)
        )
    return cursor.rowcount > 0
