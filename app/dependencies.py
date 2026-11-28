"""FastAPI 依赖：每请求一个 SQLite 连接。"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

from app.db import connect, init_db


def get_connection() -> Iterator[sqlite3.Connection]:
    connection = connect()
    init_db(connection)
    try:
        yield connection
    finally:
        connection.close()
