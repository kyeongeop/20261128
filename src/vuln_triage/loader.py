"""Load repository JSON fixtures into the SQLite database."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .database import connect, init_db, session

FIXTURE_FILES = (
    "teams",
    "people",
    "repositories",
    "packages",
    "maintenance_events",
    "vulnerabilities",
    "assignments",
    "owner_overrides",
)


def _read(fixtures_dir: Path, name: str) -> list[dict]:
    path = fixtures_dir / f"{name}.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def load_fixtures(db_path: str | Path, fixtures_dir: str | Path) -> sqlite3.Connection:
    """Create a fresh database and populate it from fixture files."""
    fixtures_dir = Path(fixtures_dir)
    conn = connect(db_path)
    init_db(conn)
    with session(conn):
        for row in _read(fixtures_dir, "teams"):
            conn.execute(
                "INSERT INTO teams(id, name) VALUES (?, ?)", (row["id"], row["name"])
            )
        for row in _read(fixtures_dir, "people"):
            conn.execute(
                "INSERT INTO people(id, username, display_name, team_id, active)"
                " VALUES (?, ?, ?, ?, ?)",
                (
                    row["id"],
                    row["username"],
                    row["display_name"],
                    row["team_id"],
                    1 if row["active"] else 0,
                ),
            )
        for row in _read(fixtures_dir, "repositories"):
            conn.execute(
                "INSERT INTO repositories(id, name, owner_team_id) VALUES (?, ?, ?)",
                (row["id"], row["name"], row["owner_team_id"]),
            )
        for row in _read(fixtures_dir, "packages"):
            conn.execute(
                "INSERT INTO packages(id, name, repository_id, owner_team_id)"
                " VALUES (?, ?, ?, ?)",
                (
                    row["id"],
                    row["name"],
                    row["repository_id"],
                    row["owner_team_id"],
                ),
            )
        for row in _read(fixtures_dir, "maintenance_events"):
            conn.execute(
                "INSERT INTO maintenance_events(id, person_id, package_id,"
                " repository_id, touched_at) VALUES (?, ?, ?, ?, ?)",
                (
                    row["id"],
                    row["person_id"],
                    row.get("package_id"),
                    row.get("repository_id"),
                    row["touched_at"],
                ),
            )
        _load_vulnerabilities(conn, _read(fixtures_dir, "vulnerabilities"))
        _load_assignments(conn, _read(fixtures_dir, "assignments"))
        _load_overrides(conn, _read(fixtures_dir, "owner_overrides"))
    return conn


def _load_vulnerabilities(conn: sqlite3.Connection, rows: list[dict]) -> None:
    for row in rows:
        conn.execute(
            "INSERT INTO vulnerabilities(external_key, title, package_name,"
            " repository_name, dedup_key, status, current_owner, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row["external_key"],
                row["title"],
                row.get("package_name"),
                row.get("repository_name"),
                row["dedup_key"],
                row.get("status", "open"),
                row.get("current_owner"),
                row["updated_at"],
            ),
        )


def _load_assignments(conn: sqlite3.Connection, rows: list[dict]) -> None:
    for row in rows:
        vuln_id = conn.execute(
            "SELECT id FROM vulnerabilities WHERE external_key = ?",
            (row["vulnerability_external_key"],),
        ).fetchone()["id"]
        conn.execute(
            "INSERT INTO assignments(vulnerability_id, assignee, assigned_at, source)"
            " VALUES (?, ?, ?, ?)",
            (vuln_id, row["assignee"], row["assigned_at"], row["source"]),
        )


def _load_overrides(conn: sqlite3.Connection, rows: list[dict]) -> None:
    for row in rows:
        vuln_id = conn.execute(
            "SELECT id FROM vulnerabilities WHERE external_key = ?",
            (row["vulnerability_external_key"],),
        ).fetchone()["id"]
        conn.execute(
            "INSERT INTO owner_overrides(vulnerability_id, owner, reason, set_by, set_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                vuln_id,
                row["owner"],
                row.get("reason"),
                row["set_by"],
                row["set_at"],
            ),
        )
