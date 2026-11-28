"""Shared pytest fixtures: isolated SQLite file per test and TestClient."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test_workbench.db")
    monkeypatch.setenv("VULN_DB_PATH", db_path)

    from app.db import init_db
    from app.main import create_app

    init_db(db_path)
    app = create_app(db_path)

    with TestClient(app) as test_client:
        test_client.db_path = db_path
        yield test_client


@pytest.fixture()
def conn(client):
    from app.db import connect

    connection = connect(client.db_path)
    try:
        yield connection
    finally:
        connection.close()
