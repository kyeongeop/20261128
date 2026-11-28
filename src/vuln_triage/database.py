"""SQLite connection management and schema for the triage workbench."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    team_id INTEGER NOT NULL REFERENCES teams(id),
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS repositories (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    owner_team_id INTEGER NOT NULL REFERENCES teams(id)
);

CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    repository_id INTEGER NOT NULL REFERENCES repositories(id),
    owner_team_id INTEGER NOT NULL REFERENCES teams(id)
);

-- One row per maintenance touch; recency is derived from touched_at.
CREATE TABLE IF NOT EXISTS maintenance_events (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id),
    package_id INTEGER REFERENCES packages(id),
    repository_id INTEGER REFERENCES repositories(id),
    touched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY,
    external_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    package_name TEXT,
    repository_name TEXT,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    current_owner TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vulns_dedup ON vulnerabilities(dedup_key);

-- Append-only audit trail of who owned each case and when it was handed off.
CREATE TABLE IF NOT EXISTS assignments (
    id INTEGER PRIMARY KEY,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id),
    assignee TEXT NOT NULL,
    assigned_at TEXT NOT NULL,
    source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assignments_vuln ON assignments(vulnerability_id);

-- A human override pins the owner forever; re-imports must not touch it.
CREATE TABLE IF NOT EXISTS owner_overrides (
    vulnerability_id INTEGER PRIMARY KEY REFERENCES vulnerabilities(id),
    owner TEXT NOT NULL,
    reason TEXT,
    set_by TEXT NOT NULL,
    set_at TEXT NOT NULL
);
"""


def connect(db_path: str | Path = ":memory:") -> sqlite3.Connection:
    """Open a database connection and make sure the schema exists."""
    # The FastAPI dependency hands one shared connection to request threads.
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


@contextmanager
def session(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Transaction boundary used by the import and override services."""
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
