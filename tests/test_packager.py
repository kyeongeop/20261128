from __future__ import annotations

import json
from pathlib import Path

from evidence_pack.config import (
    FILES_DIR,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    VERIFY_CMD_NAME,
    canonical_json,
)
from evidence_pack.hashing import hash_bytes
from evidence_pack.packager import build_package
from evidence_pack.verifier import verify_package


def test_package_contains_required_artifacts(built_package: Path) -> None:
    assert (built_package / MANIFEST_NAME).is_file()
    assert (built_package / SIGNATURE_NAME).is_file()
    assert (built_package / VERIFY_CMD_NAME).is_file()
    assert (built_package / FILES_DIR).is_dir()

    manifest = json.loads((built_package / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["file_count"] == 4
    assert len(manifest["timeline"]) == 6
    assert len(manifest["source_configuration"]) == 3
    assert manifest["exporter"]["id"] == "EMP-1042"
    assert manifest["signing_algorithm"] == "Ed25519"
    assert "BEGIN PUBLIC KEY" in manifest["public_key_pem"]


def test_each_file_has_hash_size_and_source(built_package: Path) -> None:
    manifest = json.loads((built_package / MANIFEST_NAME).read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        target = built_package / entry["path"]
        assert target.is_file()
        assert entry["hash_algorithm"] == "sha256"
        assert len(entry["hash"]) == 64
        assert entry["size"] == target.stat().st_size
        assert Path(entry["source_path"]).is_file()


def test_manifest_self_hash_matches_canonical_bytes(built_package: Path) -> None:
    manifest_path = built_package / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    stored = manifest.pop("manifest_self_hash")
    assert stored == hash_bytes(canonical_json(manifest))


def test_verify_command_documents_cli_and_api(built_package: Path) -> None:
    text = (built_package / VERIFY_CMD_NAME).read_text(encoding="utf-8")
    assert f"evidence-pack verify {built_package}" in text
    assert "/packages/verify" in text


def test_clean_package_verifies(built_package: Path) -> None:
    result = verify_package(built_package)
    assert result.valid is True
    assert result.errors == []
    assert result.checked_files == 4


def test_export_is_idempotent_and_creates_distinct_packages(
    db_path, key_paths, workspace: Path
) -> None:
    private_key, public_key = key_paths
    first = build_package(
        db_path, "INC-2026-1127-01", "EMP-1042",
        workspace / "out", private_key, public_key,
    )
    second = build_package(
        db_path, "INC-2026-1127-01", "EMP-1042",
        workspace / "out", private_key, public_key,
    )
    assert first.package_dir != second.package_dir
    assert verify_package(second.package_dir).valid is True
