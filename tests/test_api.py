import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import SEED_EVENTS


@pytest.fixture()
def client():
    app = create_app(":memory:")
    with TestClient(app) as test_client:
        for event in SEED_EVENTS:
            response = test_client.post("/api/events", json=event)
            assert response.status_code == 201
        yield test_client


def test_health(client):
    body = client.get("/api/health").json()
    assert body == {"status": "ok", "events": len(SEED_EVENTS)}


def test_query_json(client):
    body = client.get(
        "/api/query", params={"q": "host:web-1 AND level:error"}
    ).json()
    assert body["matched"] == 1
    assert body["truncated"] is False
    assert body["chains"][0][0]["message"] == "token expired for user 42"


def test_query_sequence(client):
    body = client.get(
        "/api/query",
        params={"q": "service:auth -> tag:root-cause", "limit": 10},
    ).json()
    assert body["limit"] == 10
    chain = body["chains"][0]
    assert [event["service"] for event in chain] == ["auth", "postgres"]


def test_query_csv_export(client):
    response = client.get(
        "/api/query", params={"q": "tag:evidence", "format": "csv"}
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    lines = response.text.strip().splitlines()
    assert lines[0].startswith("chain,step,id,ts,host")
    assert len(lines) == 3  # header + 2 evidence events


def test_syntax_error_returns_422_with_column_and_fragment(client):
    response = client.get("/api/query", params={"q": "host:web-1 AND pod:x"})
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["column"] == 16
    assert "pod" in detail["fragment"]
    assert "unknown field" in detail["message"]


def test_validate_endpoint(client):
    assert client.get("/api/query/validate", params={"q": "host:a -> tag:b"}).json() == {
        "valid": True
    }
    bad = client.get("/api/query/validate", params={"q": "host:"})
    assert bad.status_code == 422
    assert bad.json()["detail"]["column"] == 6


def test_limit_clamped(client):
    body = client.get("/api/query", params={"q": "host:db-1", "limit": 5000}).json()
    assert body["limit"] == 1000
