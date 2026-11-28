from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from evidence_pack.verifier import verify_package


@pytest.fixture()
def package_copy(built_package: Path, workspace: Path) -> Path:
    target = workspace / "copy"
    shutil.copytree(built_package, target)
    return target


def test_modified_evidence_file_fails(package_copy: Path) -> None:
    log = package_copy / "files" / "logs" / "api-gateway.log"
    with log.open("a", encoding="utf-8") as handle:
        handle.write("2026-11-27T10:00:00Z FAKE injected log line\n")
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("hash mismatch" in error for error in result.errors)


def test_same_size_replacement_fails(package_copy: Path) -> None:
    config = package_copy / "files" / "configs" / "billing.yaml"
    data = bytearray(config.read_bytes())
    data[10] = ord("Z") if data[10] != ord("Z") else ord("Q")
    config.write_bytes(bytes(data))
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("hash mismatch" in error for error in result.errors)


def test_removed_file_fails(package_copy: Path) -> None:
    (package_copy / "files" / "configs" / "billing.yaml").unlink()
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("declared file missing" in error for error in result.errors)


def test_added_undeclared_file_fails(package_copy: Path) -> None:
    rogue = package_copy / "files" / "logs" / "injected.log"
    rogue.write_text("unauthorized evidence\n", encoding="utf-8")
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("undeclared file present" in error for error in result.errors)


def test_manifest_tampering_fails(package_copy: Path) -> None:
    import json

    manifest_path = package_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["exporter"]["name"] = "Impostor"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")))
    result = verify_package(package_copy)
    assert result.valid is False
    joined = " ".join(result.errors)
    assert "self-hash mismatch" in joined
    assert "signature verification failed" in joined


def test_replaced_signature_fails(package_copy: Path) -> None:
    (package_copy / "manifest.sig").write_bytes(b"\x00" * 64)
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("signature verification failed" in error for error in result.errors)


def test_replaced_file_then_reshaped_manifest_still_fails(
    package_copy: Path,
) -> None:
    """An attacker cannot heal the manifest: the signature still rejects it."""
    import json

    log = package_copy / "files" / "logs" / "api-gateway.log"
    log.write_text("completely different content\n", encoding="utf-8")
    manifest_path = package_copy / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"].endswith("api-gateway.log"):
            entry["hash"] = "a" * 64
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")))
    result = verify_package(package_copy)
    assert result.valid is False
    assert any("signature verification failed" in error for error in result.errors)
