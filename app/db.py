from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    system_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    reliability REAL NOT NULL CHECK (reliability >= 0 AND reliability <= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS raw_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    source_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    occurred_at_utc TEXT NOT NULL,
    timezone TEXT,
    fields_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    UNIQUE (source_id, source_event_id)
);

CREATE INDEX IF NOT EXISTS raw_events_actor_time
    ON raw_events(actor, event_type, occurred_at_utc);

CREATE TRIGGER IF NOT EXISTS raw_events_no_update
BEFORE UPDATE ON raw_events
BEGIN
    SELECT RAISE(ABORT, 'raw_events are immutable');
END;

CREATE TRIGGER IF NOT EXISTS raw_events_no_delete
BEFORE DELETE ON raw_events
BEGIN
    SELECT RAISE(ABORT, 'raw_events are immutable');
END;

CREATE TABLE IF NOT EXISTS event_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'keep', 'split', 'unknown')),
    confidence REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    confidence_label TEXT NOT NULL,
    time_delta_seconds REAL NOT NULL,
    window_seconds INTEGER NOT NULL,
    field_diffs_json TEXT NOT NULL,
    confidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    decided_at TEXT,
    reviewer TEXT,
    decision_note TEXT
);

CREATE TABLE IF NOT EXISTS candidate_raw_events (
    candidate_id INTEGER NOT NULL REFERENCES event_candidates(id),
    raw_event_id INTEGER NOT NULL UNIQUE REFERENCES raw_events(id),
    position INTEGER NOT NULL,
    PRIMARY KEY (candidate_id, raw_event_id)
);

CREATE INDEX IF NOT EXISTS candidate_status ON event_candidates(status);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES event_candidates(id),
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    title TEXT NOT NULL,
    canonical_occurred_at_utc TEXT NOT NULL,
    canonical_raw_event_id INTEGER NOT NULL REFERENCES raw_events(id),
    confidence REAL NOT NULL,
    confidence_label TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('merged', 'single', 'unknown')),
    decision TEXT NOT NULL CHECK (decision IN ('keep', 'split', 'unknown')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline_event_sources (
    timeline_event_id INTEGER NOT NULL REFERENCES timeline_events(id),
    raw_event_id INTEGER NOT NULL UNIQUE REFERENCES raw_events(id),
    is_canonical INTEGER NOT NULL DEFAULT 0 CHECK (is_canonical IN (0, 1)),
    PRIMARY KEY (timeline_event_id, raw_event_id)
);

CREATE TABLE IF NOT EXISTS merge_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES event_candidates(id),
    decision TEXT NOT NULL CHECK (decision IN ('keep', 'split', 'unknown')),
    reviewer TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    previous_status TEXT NOT NULL,
    resulting_event_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS merge_decisions_no_update
BEFORE UPDATE ON merge_decisions
BEGIN
    SELECT RAISE(ABORT, 'merge_decisions are immutable');
END;

CREATE TRIGGER IF NOT EXISTS merge_decisions_no_delete
BEFORE DELETE ON merge_decisions
BEGIN
    SELECT RAISE(ABORT, 'merge_decisions are immutable');
END;
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
