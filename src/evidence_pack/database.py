"""SQLite storage for incident timeline, evidence metadata and exporters."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    sequence INTEGER NOT NULL,
    event_time TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS evidence_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    location TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS evidence_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    source_id INTEGER REFERENCES evidence_sources(id),
    relative_path TEXT NOT NULL,
    absolute_path TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    bytes_size INTEGER NOT NULL,
    UNIQUE(incident_id, relative_path)
);

CREATE TABLE IF NOT EXISTS exporters (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    team TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS exports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    exporter_id TEXT NOT NULL REFERENCES exporters(id),
    package_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(db_path: Path) -> None:
    with connect(db_path) as connection:
        connection.executescript(SCHEMA)


def fetch_incident(connection: sqlite3.Connection, incident_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
    ).fetchone()
    if row is None:
        raise KeyError(f"incident {incident_id!r} not found")
    return dict(row)


def fetch_timeline(
    connection: sqlite3.Connection, incident_id: str
) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT sequence, event_time, actor, action, detail "
        "FROM timeline_events WHERE incident_id = ? ORDER BY sequence, event_time",
        (incident_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_sources(
    connection: sqlite3.Connection, incident_id: str
) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT name, source_type, location, collected_at, config_json "
        "FROM evidence_sources WHERE incident_id = ? ORDER BY id",
        (incident_id,),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["config"] = json.loads(item.pop("config_json"))
        result.append(item)
    return result


def fetch_files(
    connection: sqlite3.Connection, incident_id: str
) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT relative_path, absolute_path, media_type, bytes_size "
        "FROM evidence_files WHERE incident_id = ? ORDER BY relative_path",
        (incident_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_exporter(connection: sqlite3.Connection, exporter_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT * FROM exporters WHERE id = ?", (exporter_id,)
    ).fetchone()
    if row is None:
        raise KeyError(f"exporter {exporter_id!r} not found")
    return dict(row)


def record_export(
    connection: sqlite3.Connection,
    incident_id: str,
    exporter_id: str,
    package_name: str,
    created_at: str,
) -> None:
    connection.execute(
        "INSERT INTO exports (incident_id, exporter_id, package_name, created_at) "
        "VALUES (?, ?, ?, ?)",
        (incident_id, exporter_id, package_name, created_at),
    )
