"""SQLite storage for timeline events and evidence links."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS evidence_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    line_hash TEXT NOT NULL,
    file_hash TEXT NOT NULL,
    line_content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS principals (
    token TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    permissions TEXT NOT NULL
);
"""

SEED_PRINCIPALS = [
    ("admin-token", "admin", "events:read events:write evidence:read"),
    ("viewer-token", "viewer", "events:read evidence:read"),
    ("reporter-token", "reporter", "events:read events:write"),
]


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str | Path) -> None:
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT OR IGNORE INTO principals (token, name, permissions)"
            " VALUES (?, ?, ?)",
            SEED_PRINCIPALS,
        )
        conn.commit()
    finally:
        conn.close()
