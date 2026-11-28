"""SQLite persistence for normalized advisories and their raw records."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .models import NormalizedAdvisory

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS advisories (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    cve_id TEXT,
    title TEXT NOT NULL,
    summary TEXT,
    severity TEXT NOT NULL,
    severity_score REAL,
    severity_vector TEXT,
    raw_format TEXT NOT NULL,
    raw_record TEXT NOT NULL,
    imported_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (source, source_ref)
);

CREATE TABLE IF NOT EXISTS advisory_packages (
    id INTEGER PRIMARY KEY,
    advisory_id INTEGER NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    purl TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    cpe TEXT,
    UNIQUE (advisory_id, purl)
);

CREATE TABLE IF NOT EXISTS affected_ranges (
    id INTEGER PRIMARY KEY,
    package_id INTEGER NOT NULL REFERENCES advisory_packages(id) ON DELETE CASCADE,
    introduced TEXT,
    fixed TEXT,
    last_affected TEXT,
    constraint_text TEXT
);

CREATE TABLE IF NOT EXISTS advisory_references (
    id INTEGER PRIMARY KEY,
    advisory_id INTEGER NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'web',
    title TEXT,
    UNIQUE (advisory_id, url)
);

CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories(cve_id);
CREATE INDEX IF NOT EXISTS idx_packages_purl ON advisory_packages(purl);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def upsert_advisory(
    conn: sqlite3.Connection, advisory: NormalizedAdvisory, raw_format: str
) -> str:
    """Insert an advisory or update the existing one in place.

    The ``(source, source_ref)`` unique constraint is the idempotency key:
    re-importing the same source record never creates a second case.
    Returns ``"created"`` or ``"updated"``.
    """
    payload = (
        advisory.source,
        advisory.source_ref,
        advisory.cve_id,
        advisory.title,
        advisory.summary,
        advisory.severity.value,
        advisory.severity_score,
        advisory.severity_vector,
        raw_format,
        json.dumps(advisory.raw, ensure_ascii=False, sort_keys=True),
    )
    with transaction(conn):
        existing = conn.execute(
            "SELECT id FROM advisories WHERE source = ? AND source_ref = ?",
            (advisory.source, advisory.source_ref),
        ).fetchone()
        if existing is None:
            cur = conn.execute(
                """
                INSERT INTO advisories (
                    source, source_ref, cve_id, title, summary, severity,
                    severity_score, severity_vector, raw_format, raw_record
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
            advisory_id = cur.lastrowid
            status = "created"
        else:
            advisory_id = existing["id"]
            conn.execute(
                """
                UPDATE advisories SET
                    cve_id = ?, title = ?, summary = ?, severity = ?,
                    severity_score = ?, severity_vector = ?, raw_format = ?,
                    raw_record = ?, updated_at = datetime('now')
                WHERE id = ?
                """,
                payload[2:] + (advisory_id,),
            )
            conn.execute(
                "DELETE FROM affected_ranges WHERE package_id IN "
                "(SELECT id FROM advisory_packages WHERE advisory_id = ?)",
                (advisory_id,),
            )
            conn.execute(
                "DELETE FROM advisory_packages WHERE advisory_id = ?",
                (advisory_id,),
            )
            conn.execute(
                "DELETE FROM advisory_references WHERE advisory_id = ?",
                (advisory_id,),
            )
            status = "updated"
        _insert_children(conn, advisory_id, advisory)
    return status


def _insert_children(
    conn: sqlite3.Connection, advisory_id: int, advisory: NormalizedAdvisory
) -> None:
    package_ids: dict[str, int] = {}
    for package in advisory.packages:
        cur = conn.execute(
            """
            INSERT INTO advisory_packages (advisory_id, purl, ecosystem, name, cpe)
            VALUES (?, ?, ?, ?, ?)
            """,
            (advisory_id, package.purl, package.ecosystem, package.name, package.cpe),
        )
        package_ids[package.purl] = cur.lastrowid

    for purl, ranges in advisory.affected_ranges.items():
        package_id = package_ids.get(purl)
        if package_id is None:
            continue
        for rng in ranges:
            conn.execute(
                """
                INSERT INTO affected_ranges
                    (package_id, introduced, fixed, last_affected, constraint_text)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    package_id,
                    rng.introduced,
                    rng.fixed,
                    rng.last_affected,
                    rng.constraint,
                ),
            )

    seen_urls: set[str] = set()
    for ref in advisory.references:
        if ref.url in seen_urls:
            continue
        seen_urls.add(ref.url)
        conn.execute(
            """
            INSERT OR IGNORE INTO advisory_references (advisory_id, url, kind, title)
            VALUES (?, ?, ?, ?)
            """,
            (advisory_id, ref.url, ref.kind, ref.title),
        )
