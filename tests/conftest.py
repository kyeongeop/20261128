"""pytest 公共夹具：临时数据库、TestClient、fixture 数据。"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture()
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "test_incident.db"
    monkeypatch.setenv("INCIDENT_DB_PATH", str(db_path))
    return db_path


@pytest.fixture()
def client(temp_db: Path) -> TestClient:
    # 延迟导入，确保环境变量先于 app 模块读取数据库路径。
    from app.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture()
def sample_incident() -> dict:
    return json.loads(
        (FIXTURES_DIR / "sample_incident.json").read_text(encoding="utf-8")
    )


@pytest.fixture()
def default_rules() -> list[dict]:
    return json.loads(
        (FIXTURES_DIR / "default_rules.json").read_text(encoding="utf-8")
    )


@pytest.fixture()
def created_incident(client: TestClient, sample_incident: dict) -> dict:
    response = client.post(
        "/incidents",
        json={
            "incident_id": sample_incident["incident_id"],
            "title": sample_incident["title"],
            "severity": sample_incident["severity"],
            "payload": sample_incident,
        },
    )
    assert response.status_code == 201, response.text
    return sample_incident
