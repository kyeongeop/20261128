"""Idempotent vulnerability import that preserves manual owner overrides."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

from .database import session


def import_vulnerabilities(
    conn: sqlite3.Connection, records: list[dict]
) -> dict[str, int]:
    """Upsert vulnerability records.

    Returns counters: ``inserted``, ``updated`` and ``overrides_preserved``.

    Rules:
    * ``external_key`` identifies a case; repeated imports update instead of
      duplicating rows.
    * ``current_owner`` coming from an external feed is ignored whenever a
      manual override exists, so a human decision is never reverted.
    * Assignment rows are only appended when the owner actually changes and
      no override is pinning the case.
    """
    counters = {"inserted": 0, "updated": 0, "overrides_preserved": 0}
    with session(conn):
        for record in records:
            existing = conn.execute(
                "SELECT id, current_owner FROM vulnerabilities"
                " WHERE external_key = ?",
                (record["external_key"],),
            ).fetchone()
            override = None
            if existing is not None:
                override = conn.execute(
                    "SELECT owner FROM owner_overrides WHERE vulnerability_id = ?",
                    (existing["id"],),
                ).fetchone()
            incoming_owner = record.get("current_owner")
            if override is not None:
                effective_owner = override["owner"]
                counters["overrides_preserved"] += 1
            else:
                effective_owner = incoming_owner

            if existing is None:
                conn.execute(
                    "INSERT INTO vulnerabilities(external_key, title, package_name,"
                    " repository_name, dedup_key, status, current_owner, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        record["external_key"],
                        record["title"],
                        record.get("package_name"),
                        record.get("repository_name"),
                        record["dedup_key"],
                        record.get("status", "open"),
                        effective_owner,
                        record["updated_at"],
                    ),
                )
                counters["inserted"] += 1
                if effective_owner:
                    vuln_id = conn.execute(
                        "SELECT id FROM vulnerabilities WHERE external_key = ?",
                        (record["external_key"],),
                    ).fetchone()["id"]
                    conn.execute(
                        "INSERT INTO assignments(vulnerability_id, assignee,"
                        " assigned_at, source) VALUES (?, ?, ?, 'import')",
                        (vuln_id, effective_owner, record["updated_at"]),
                    )
            else:
                conn.execute(
                    "UPDATE vulnerabilities SET title = ?, package_name = ?,"
                    " repository_name = ?, dedup_key = ?, status = ?,"
                    " current_owner = ?, updated_at = ? WHERE id = ?",
                    (
                        record["title"],
                        record.get("package_name"),
                        record.get("repository_name"),
                        record["dedup_key"],
                        record.get("status", "open"),
                        effective_owner,
                        record["updated_at"],
                        existing["id"],
                    ),
                )
                counters["updated"] += 1
                if (
                    effective_owner
                    and effective_owner != existing["current_owner"]
                    and override is None
                ):
                    conn.execute(
                        "INSERT INTO assignments(vulnerability_id, assignee,"
                        " assigned_at, source) VALUES (?, ?, ?, 'import')",
                        (
                            existing["id"],
                            effective_owner,
                            record["updated_at"],
                        ),
                    )
    return counters


def now_iso() -> str:
    return datetime.now(UTC).isoformat()
