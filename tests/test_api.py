from app.repository import count_advisories


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_import_fixtures_endpoint_is_idempotent(client, db_connection):
    first = client.post("/imports/fixtures")
    assert first.status_code == 200
    body = first.json()
    assert body["advisories_created"] == 5
    assert body["errors"] == []
    assert count_advisories(db_connection) == 5

    second = client.post("/imports/fixtures")
    assert second.json()["advisories_created"] == 0
    assert second.json()["advisories_updated"] == 5
    assert count_advisories(db_connection) == 5


def test_list_and_detail_endpoints_return_unified_shape(client):
    client.post("/imports/fixtures")

    listing = client.get("/advisories").json()
    assert listing["total"] == 5
    assert len(listing["items"]) == 5

    detail = client.get("/advisories/osv/GHSA-aaaa-bbbb-cccc").json()
    assert detail["source"] == "osv"
    assert detail["severity"] == "critical"
    assert detail["packages"][0]["purl"].startswith("pkg:npm/")
    assert detail["references"]
    assert detail["raw_record"]["id"] == "GHSA-aaaa-bbbb-cccc"


def test_detail_unknown_advisory_returns_404(client):
    response = client.get("/advisories/osv/does-not-exist")
    assert response.status_code == 404


def test_directory_import_endpoint(client, fixture_paths):
    response = client.post(
        "/imports/directory", json={"path": str(fixture_paths["osv"])}
    )
    assert response.status_code == 200
    assert response.json()["advisories_created"] == 1


def test_upload_endpoint_imports_single_file(client, fixture_paths):
    payload = fixture_paths["csv"].read_bytes()
    response = client.post(
        "/imports/upload?filename=distributor-feed.csv",
        content=payload,
        headers={"content-type": "text/csv"},
    )
    assert response.status_code == 200
    assert response.json()["advisories_created"] == 2


def test_upload_rejects_unsupported_suffix(client):
    response = client.post(
        "/imports/upload?filename=notes.txt",
        content=b"hello",
        headers={"content-type": "text/plain"},
    )
    assert response.status_code == 415


def test_directory_import_missing_path_returns_404(client):
    response = client.post("/imports/directory", json={"path": "/no/such/path"})
    assert response.status_code == 404
