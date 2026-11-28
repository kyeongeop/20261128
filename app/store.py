"""SQLite storage for timeline events.

Timestamps are normalized to UTC ISO-8601 with microseconds so that
lexicographic ordering matches chronological ordering.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    host TEXT NOT NULL,
    service TEXT NOT NULL DEFAULT '',
    level TEXT NOT NULL DEFAULT 'info',
    type TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    duration_ms REAL,
    tags TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts, id);
CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events (host, ts);
"""


def normalize_ts(value: str) -> str:
    """Parse an ISO-8601 string and normalize to UTC with microseconds."""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class EventStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def add_event(
        self,
        ts: str,
        host: str,
        service: str = "",
        level: str = "info",
        type: str = "",
        message: str = "",
        trace_id: str = "",
        duration_ms: float | None = None,
        tags: list[str] | None = None,
    ) -> int:
        cursor = self.conn.execute(
            """
            INSERT INTO events (ts, host, service, level, type, message,
                                trace_id, duration_ms, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                normalize_ts(ts),
                host,
                service,
                level.lower(),
                type,
                message,
                trace_id,
                duration_ms,
                json.dumps(tags or []),
            ),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def fetch(self, where: str, params: list, limit: int) -> list[dict]:
        sql = f"SELECT * FROM events {where} ORDER BY ts, id LIMIT ?"
        rows = self.conn.execute(sql, (*params, limit)).fetchall()
        return [row_to_dict(row) for row in rows]

    def count(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])


def row_to_dict(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["tags"] = json.loads(data["tags"])
    return data
