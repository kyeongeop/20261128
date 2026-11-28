from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vuln_triage.app import create_app
from vuln_triage.loader import load_fixtures

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"
FIXED_NOW = datetime(2026, 11, 28, 0, 0, 0, tzinfo=UTC)


@pytest.fixture()
def conn():
    connection = load_fixtures(":memory:", FIXTURES_DIR)
    yield connection
    connection.close()


@pytest.fixture()
def client():
    app = create_app(":memory:", FIXTURES_DIR)
    yield TestClient(app)
