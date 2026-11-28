import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "test.db"))
    with TestClient(app) as c:
        yield c


def make_case(client, title, assignee, aliases, observations):
    resp = client.post(
        "/cases",
        json={
            "title": title,
            "assignee": assignee,
            "aliases": aliases,
            "observations": observations,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()
