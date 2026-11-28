"""Import wizard orchestration: preview -> merged timeline -> commit to case."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .detection import (
    SOURCE_AUTH_LOG,
    detect_source,
)
from .models import FileReport, ImportError_
from .parsers import parse_auth_log, parse_network_connections, parse_process_events

PARSERS = {
    "process_events": parse_process_events,
    "network_connections": parse_network_connections,
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_case(conn: sqlite3.Connection, name: str) -> int:
    cur = conn.execute("INSERT INTO cases (name, created_at) VALUES (?, ?)",
                       (name, _utcnow()))
    conn.commit()
    return cur.lastrowid


def preview_import(conn: sqlite3.Connection,
                   files: list[tuple[str, bytes]],
                   default_timezone: str = "UTC",
                   default_year: int | None = None) -> dict:
    """Stage events for every recognizable file; record errors for the rest.

    Unrecognized files and bad rows are persisted in import_errors with the
    original path and reason - nothing is silently dropped.
    """
    try:
        tz = ZoneInfo(default_timezone)
    except ZoneInfoNotFoundError:
        raise ValueError(f"unknown timezone: {default_timezone}")
    year = default_year or datetime.now(timezone.utc).year

    session_id = conn.execute(
        "INSERT INTO import_sessions (status, default_timezone, created_at) "
        "VALUES ('previewed', ?, ?)", (default_timezone, _utcnow())).lastrowid

    reports: list[FileReport] = []
    for path, raw in files:
        report = FileReport(source_path=path, detected_type=None)
        reports.append(report)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            _record_error(conn, session_id,
                          ImportError_(path, "detect", f"not UTF-8 text: {exc}"))
            report.error_count += 1
            continue

        source_type, field_mapping, reason = detect_source(text, path)
        if source_type is None:
            _record_error(conn, session_id, ImportError_(path, "detect", reason))
            report.error_count += 1
            continue

        report.detected_type = source_type
        report.field_mapping = field_mapping
        if source_type == SOURCE_AUTH_LOG:
            events, errors, tz_source = parse_auth_log(text, path, tz, year)
        else:
            events, errors, tz_source = PARSERS[source_type](
                text, path, field_mapping, tz)

        report.timezone = default_timezone
        report.timezone_source = tz_source
        report.hosts = sorted({e.host for e in events})
        report.event_types = sorted({e.event_type for e in events})
        report.event_count = len(events)
        report.error_count = len(errors)

        params = [dict(e.to_row(), session_id=session_id)
                  for e in sorted(events, key=lambda e: e.ts)]
        conn.executemany(
            "INSERT INTO staged_events (session_id, ts, host, event_type, "
            "source_type, summary, details, source_path, line_no) VALUES "
            "(:session_id, :ts, :host, :event_type, :source_type, :summary, "
            ":details, :source_path, :line_no)", params)
        for err in errors:
            _record_error(conn, session_id, err)
    conn.commit()

    return {
        "session_id": session_id,
        "default_timezone": default_timezone,
        "files": [r.__dict__ for r in reports],
        "timeline": get_preview_timeline(conn, session_id),
        "errors": get_errors(conn, session_id),
    }


def _record_error(conn, session_id: int, err: ImportError_) -> None:
    conn.execute(
        "INSERT INTO import_errors (session_id, source_path, stage, reason, "
        "line_no) VALUES (?, ?, ?, ?, ?)",
        (session_id, err.source_path, err.stage, err.reason, err.line_no))


def _rows_to_events(rows) -> list[dict]:
    out = []
    for r in rows:
        d = dict(r)
        d["details"] = json.loads(d["details"])
        out.append(d)
    return out


def get_preview_timeline(conn, session_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT ts, host, event_type, source_type, summary, details, "
        "source_path, line_no FROM staged_events WHERE session_id = ? "
        "ORDER BY ts, id", (session_id,)).fetchall()
    return _rows_to_events(rows)


def get_errors(conn, session_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT source_path, stage, reason, line_no FROM import_errors "
        "WHERE session_id = ? ORDER BY id", (session_id,)).fetchall()
    return [dict(r) for r in rows]


def commit_import(conn, session_id: int, case_id: int) -> dict:
    """Write the previewed timeline into the case. Idempotent per session."""
    session = conn.execute(
        "SELECT status FROM import_sessions WHERE id = ?",
        (session_id,)).fetchone()
    if session is None:
        raise KeyError(f"import session {session_id} not found")
    if conn.execute(
            "SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
        raise KeyError(f"case {case_id} not found")
    if session["status"] == "committed":
        return {"session_id": session_id, "case_id": case_id, "committed": 0,
                "already_committed": True}

    conn.execute(
        "INSERT INTO events (case_id, session_id, ts, host, event_type, "
        "source_type, summary, details, source_path, line_no) "
        "SELECT ?, session_id, ts, host, event_type, source_type, summary, "
        "details, source_path, line_no FROM staged_events WHERE session_id = ?",
        (case_id, session_id))
    conn.execute("UPDATE import_sessions SET status = 'committed' WHERE id = ?",
                 (session_id,))
    conn.commit()
    count = conn.execute(
        "SELECT COUNT(*) AS c FROM events WHERE session_id = ?",
        (session_id,)).fetchone()["c"]
    return {"session_id": session_id, "case_id": case_id, "committed": count,
            "already_committed": False}


def get_case_timeline(conn, case_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT ts, host, event_type, source_type, summary, details, "
        "source_path, line_no, session_id FROM events WHERE case_id = ? "
        "ORDER BY ts, id", (case_id,)).fetchall()
    return _rows_to_events(rows)
