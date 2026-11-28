"""SQLite storage layer for the vulnerability triage workbench."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',          -- open | merged
    assignee TEXT,
    merged_into INTEGER REFERENCES cases(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS case_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    alias TEXT NOT NULL,                          -- e.g. CVE-2024-1111, GHSA-xxxx
    source TEXT NOT NULL,                         -- which database reported it
    UNIQUE (case_id, alias)
);

CREATE TABLE IF NOT EXISTS source_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    source TEXT NOT NULL,                         -- e.g. NVD, GitHub Advisory, CNVD
    description TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '[]',          -- JSON array of evidence items
    observed_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS assignee_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    assignee TEXT,
    reason TEXT NOT NULL,
    changed_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS merge_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    primary_case_id INTEGER NOT NULL REFERENCES cases(id),
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',       -- pending | confirmed | rejected
    created_by TEXT NOT NULL,
    decided_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS merge_proposal_members (
    proposal_id INTEGER NOT NULL REFERENCES merge_proposals(id),
    case_id INTEGER NOT NULL REFERENCES cases(id),
    PRIMARY KEY (proposal_id, case_id)
);

CREATE TABLE IF NOT EXISTS merge_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL REFERENCES merge_proposals(id),
    primary_case_id INTEGER NOT NULL REFERENCES cases(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    split_at TEXT,
    split_by TEXT
);

CREATE TABLE IF NOT EXISTS merge_event_members (
    event_id INTEGER NOT NULL REFERENCES merge_events(id),
    case_id INTEGER NOT NULL REFERENCES cases(id),
    assignee_snapshot TEXT,                       -- assignee before the merge
    PRIMARY KEY (event_id, case_id)
);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
