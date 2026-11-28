"""SQLite connection management and schema management.

Uses only the standard library ``sqlite3`` module. Each request gets its
own connection; the file path is configured with ``VULN_DB_PATH`` so tests
can point the app at a temporary database.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

DEFAULT_DB_FILENAME = "vuln_workbench.db"

# Backwards-compatible constant; live resolution happens in resolve_db_path()
# so tests can redirect the database via VULN_DB_PATH without reloading modules.
DEFAULT_DB_PATH = os.environ.get(
    "VULN_DB_PATH",
    os.path.join(os.getcwd(), DEFAULT_DB_FILENAME),
)


def resolve_db_path() -> str:
    return os.environ.get(
        "VULN_DB_PATH",
        os.path.join(os.getcwd(), DEFAULT_DB_FILENAME),
    )

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS policy_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deadline_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    reachability TEXT,
    asset_exposure TEXT,
    data_level TEXT,
    days INTEGER NOT NULL CHECK (days >= 0),
    priority INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exceptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    extension_days INTEGER NOT NULL CHECK (extension_days >= 0),
    status TEXT NOT NULL DEFAULT 'active',
    effective_from TEXT NOT NULL,
    effective_to TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    external_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    severity TEXT,
    reachability TEXT NOT NULL,
    asset_exposure TEXT NOT NULL,
    data_level TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    discovered_at TEXT NOT NULL,
    due_at TEXT NOT NULL,
    base_days INTEGER NOT NULL,
    extension_days INTEGER NOT NULL DEFAULT 0,
    rule_id INTEGER,
    rule_name TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    rule_snapshot TEXT NOT NULL,
    exception_ids TEXT NOT NULL DEFAULT '',
    exception_snapshot TEXT NOT NULL DEFAULT '',
    policy_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (rule_id) REFERENCES deadline_rules (id)
);

CREATE TABLE IF NOT EXISTS deadline_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vulnerability_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    old_due_at TEXT,
    new_due_at TEXT NOT NULL,
    old_policy_version INTEGER,
    new_policy_version INTEGER NOT NULL,
    rule_name TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    batch_id TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities (id)
);

CREATE TABLE IF NOT EXISTS recalc_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_uuid TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT '',
    matched_count INTEGER NOT NULL,
    changed_count INTEGER NOT NULL,
    from_policy_version INTEGER NOT NULL,
    to_policy_version INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


def connect(db_path: str | None = None) -> sqlite3.Connection:
    """Open a connection with row factory and sane pragmas."""
    path = db_path or resolve_db_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def session(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Commit on success, roll back on error, always close."""
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> None:
    """Create schema and seed the default policy on an empty database."""
    from .seed import seed_default_policy

    with session(db_path) as conn:
        conn.executescript(SCHEMA)
        seed_default_policy(conn)


def get_db() -> Iterator[sqlite3.Connection]:
    """FastAPI dependency yielding a request-scoped connection."""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
