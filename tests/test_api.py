from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from evidence_pack.api import create_app


def test_health() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_export_and_verify_round_trip(
    db_path: Path, key_paths: tuple[Path, Path], workspace: Path
) -> None:
    private_key, public_key = key_paths
    client = TestClient(create_app())

    response = client.post(
        "/packages/export",
        json={
            "database": str(db_path),
            "incident_id": "INC-2026-1127-01",
            "exporter_id": "EMP-1042",
            "output": str(workspace / "api-out"),
            "private_key": str(private_key),
            "public_key": str(public_key),
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["file_count"] == 4
    package_dir = Path(payload["package_dir"])

    verify_response = client.post(
        "/packages/verify", json={"package_path": str(package_dir)}
    )
    assert verify_response.status_code == 200
    body = verify_response.json()
    assert body["valid"] is True
    assert body["checked_files"] == 4


def test_verify_reports_tampered_package(
    built_package: Path, workspace: Path
) -> None:
    import shutil

    copy = workspace / "tampered"
    shutil.copytree(built_package, copy)
    (copy / "files" / "logs" / "deploy-history.txt").write_text(
        "forged deployment record\n", encoding="utf-8"
    )

    client = TestClient(create_app())
    response = client.post(
        "/packages/verify", json={"package_path": str(copy)}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is False
    assert any("hash mismatch" in error for error in body["errors"])


def test_verify_missing_directory_returns_404(workspace: Path) -> None:
    client = TestClient(create_app())
    response = client.post(
        "/packages/verify", json={"package_path": str(workspace / "missing")}
    )
    assert response.status_code == 404


def test_export_unknown_incident_returns_404(
    db_path: Path, key_paths: tuple[Path, Path], workspace: Path
) -> None:
    private_key, public_key = key_paths
    client = TestClient(create_app())
    response = client.post(
        "/packages/export",
        json={
            "database": str(db_path),
            "incident_id": "UNKNOWN",
            "exporter_id": "EMP-1042",
            "output": str(workspace / "out"),
            "private_key": str(private_key),
            "public_key": str(public_key),
        },
    )
    assert response.status_code == 404
