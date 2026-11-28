"""Shared FastAPI dependencies."""
from __future__ import annotations

import sqlite3
from functools import lru_cache

from .config import Settings, get_settings
from .db import connect, init_db


@lru_cache
def _settings() -> Settings:
    return get_settings()


def get_connection() -> sqlite3.Connection:
    settings = _settings()
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(settings.db_path)
    init_db(conn)
    try:
        yield conn
    finally:
        conn.close()
