"""SQLite 连接与表结构。

数据库路径由环境变量 ``DB_PATH`` 决定，测试时可指向临时文件。
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager


DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "incident.db")


class DictRow(dict):
    """同时支持键访问与属性访问的行对象，便于 Pydantic 序列化。"""

    def __getattr__(self, name: str):  # pragma: no cover - 简单委托
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def dict_row_factory(cursor: sqlite3.Cursor, row: tuple) -> DictRow:
    return DictRow(
        (column[0], value) for column, value in zip(cursor.description, row)
    )


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS analysts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_id INTEGER NOT NULL REFERENCES analysts(id),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'closed')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS case_members (
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL REFERENCES analysts(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'readonly')),
    PRIMARY KEY (case_id, analyst_id)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unconfirmed'
        CHECK (status IN ('unconfirmed', 'confirmed')),
    created_by INTEGER NOT NULL REFERENCES analysts(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'completed', 'rejected')),
    created_by INTEGER NOT NULL REFERENCES analysts(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'collected')),
    created_by INTEGER NOT NULL REFERENCES analysts(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS handovers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    outgoing_analyst_id INTEGER NOT NULL REFERENCES analysts(id),
    incoming_analyst_id INTEGER NOT NULL REFERENCES analysts(id),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'confirmed')),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    confirmed_at TEXT
);

-- 交接清单条目：每次刷新整体重建（仅在交接单处于 draft 时）。
CREATE TABLE IF NOT EXISTS handover_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handover_id INTEGER NOT NULL REFERENCES handovers(id) ON DELETE CASCADE,
    section TEXT NOT NULL CHECK (
        section IN ('unconfirmed_event', 'open_hypothesis',
                    'pending_evidence', 'permission_note')
    ),
    ref_type TEXT NOT NULL,
    ref_id INTEGER,
    content TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
);

-- 手写备注：只追加（append-only）。刷新清单与确认交接都不会修改或删除本表。
CREATE TABLE IF NOT EXISTS handover_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handover_id INTEGER NOT NULL REFERENCES handovers(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL REFERENCES analysts(id),
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def get_db_path() -> str:
    return os.environ.get("DB_PATH", DEFAULT_DB_PATH)


def connect(db_path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or get_db_path())
    conn.row_factory = dict_row_factory
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str | None = None) -> None:
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_db() -> Iterator[sqlite3.Connection]:
    """FastAPI 依赖：按请求提供一个数据库连接。"""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
