"""SQLite 存储层:分诊批次与可达性结论。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app.reachability import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS triages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_root TEXT NOT NULL,
    entry_points TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    triage_id INTEGER NOT NULL REFERENCES triages(id) ON DELETE CASCADE,
    cve TEXT NOT NULL,
    package TEXT NOT NULL,
    function TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('reachable', 'unreachable', 'unknown')),
    path TEXT NOT NULL,
    reason TEXT NOT NULL
);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def insert_triage(
    conn: sqlite3.Connection, source_root: str, entry_points: list[str]
) -> int:
    cursor = conn.execute(
        "INSERT INTO triages (source_root, entry_points) VALUES (?, ?)",
        (source_root, json.dumps(entry_points, ensure_ascii=False)),
    )
    return int(cursor.lastrowid)


def insert_findings(
    conn: sqlite3.Connection, triage_id: int, findings: list[Finding]
) -> list[int]:
    ids: list[int] = []
    for finding in findings:
        cursor = conn.execute(
            "INSERT INTO findings"
            " (triage_id, cve, package, function, verdict, path, reason)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                triage_id,
                finding.cve,
                finding.package,
                finding.function,
                finding.verdict,
                json.dumps(finding.path, ensure_ascii=False),
                finding.reason,
            ),
        )
        ids.append(int(cursor.lastrowid))
    conn.commit()
    return ids


def _row_to_finding(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "triage_id": row["triage_id"],
        "cve": row["cve"],
        "package": row["package"],
        "function": row["function"],
        "verdict": row["verdict"],
        "path": json.loads(row["path"]),
        "reason": row["reason"],
    }


def list_triages(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM triages ORDER BY id DESC"
    ).fetchall()
    return [
        {
            "id": row["id"],
            "source_root": row["source_root"],
            "entry_points": json.loads(row["entry_points"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def get_triage(
    conn: sqlite3.Connection, triage_id: int, verdict: str | None = None
) -> dict | None:
    row = conn.execute(
        "SELECT * FROM triages WHERE id = ?", (triage_id,)
    ).fetchone()
    if row is None:
        return None
    sql = "SELECT * FROM findings WHERE triage_id = ?"
    params: list = [triage_id]
    if verdict:
        sql += " AND verdict = ?"
        params.append(verdict)
    findings = [
        _row_to_finding(r)
        for r in conn.execute(sql + " ORDER BY id", params).fetchall()
    ]
    return {
        "id": row["id"],
        "source_root": row["source_root"],
        "entry_points": json.loads(row["entry_points"]),
        "created_at": row["created_at"],
        "findings": findings,
    }
