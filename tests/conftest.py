from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import connect, init_db
from app.dependencies import get_connection
from app.main import create_app

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "sources"


@pytest.fixture
def db_connection(tmp_path):
    conn = connect(tmp_path / "test_triage.db")
    init_db(conn)
    yield conn
    conn.close()


@pytest.fixture
def client(db_connection):
    app = create_app()

    def override_connection():
        yield db_connection

    app.dependency_overrides[get_connection] = override_connection
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def fixture_paths():
    return {
        "osv": FIXTURES / "osv" / "GHSA-aaaa-bbbb-cccc.json",
        "cvrf": FIXTURES / "cvrf" / "vendor-bulletin-2026-11.xml",
        "csv": FIXTURES / "vendor_csv" / "distributor-feed.csv",
        "root": FIXTURES,
    }
