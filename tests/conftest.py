"""pytest 夹具：每个测试使用独立的临时 SQLite 数据库。"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch) -> Iterator[TestClient]:
    db_path = tmp_path / "test_incident.db"
    monkeypatch.setenv("DB_PATH", str(db_path))

    # 延迟导入，确保 app.database 读取到被 monkeypatch 后的 DB_PATH。
    from app import database
    from app.main import create_app

    assert database.get_db_path() == str(db_path)
    database.init_db(str(db_path))
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client

    assert os.path.exists(db_path)
