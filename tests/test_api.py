"""FastAPI 分诊接口测试。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_DB_PATH", str(tmp_path / "triage.db"))
    with TestClient(app) as test_client:
        yield test_client


def _payload(sample_root, sample_vulns) -> dict:
    return {
        "source_root": str(sample_root),
        "entry_points": ["main"],
        "vulnerabilities": sample_vulns,
    }


def test_create_triage_returns_three_level_findings(
    client, sample_root, sample_vulns
):
    response = client.post("/triages", json=_payload(sample_root, sample_vulns))
    assert response.status_code == 201
    body = response.json()
    verdicts = {f["cve"]: f["verdict"] for f in body["findings"]}
    assert verdicts == {
        "CVE-2026-0001": "reachable",
        "CVE-2026-0002": "unknown",
        "CVE-2026-0003": "unreachable",
    }
    reachable = next(
        f for f in body["findings"] if f["verdict"] == "reachable"
    )
    assert reachable["path"][0] == "main.<module>"
    assert reachable["path"][-1] == "vulnlib.danger.run"


def test_findings_persisted_and_filterable(
    client, sample_root, sample_vulns
):
    created = client.post(
        "/triages", json=_payload(sample_root, sample_vulns)
    ).json()
    triage_id = created["id"]

    listed = client.get("/triages").json()
    assert any(t["id"] == triage_id for t in listed)

    filtered = client.get(
        f"/triages/{triage_id}", params={"verdict": "reachable"}
    ).json()
    assert len(filtered["findings"]) == 1
    assert filtered["findings"][0]["verdict"] == "reachable"


def test_invalid_source_root_returns_400(client, sample_vulns):
    response = client.post(
        "/triages",
        json={
            "source_root": "/nonexistent/path",
            "entry_points": ["main"],
            "vulnerabilities": sample_vulns,
        },
    )
    assert response.status_code == 400


def test_missing_triage_returns_404(client):
    assert client.get("/triages/9999").status_code == 404
