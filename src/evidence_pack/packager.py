"""One-click evidence package assembly, signing and verification."""
from __future__ import annotations

import shutil
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import database
from .config import (
    FILES_DIR,
    HASH_ALGORITHM,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    SIGNING_ALGORITHM,
    VERIFY_CMD_NAME,
    canonical_json,
)
from .hashing import hash_bytes, hash_file
from .signing import (
    generate_private_key,
    load_private_key,
    public_key_to_pem,
    save_key_pair,
    sign,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class PackageResult:
    package_dir: Path
    manifest_path: Path
    signature_path: Path
    verify_command_path: Path
    file_count: int


def ensure_signing_key(
    private_key_path: Path, public_key_path: Path
) -> tuple[object, bool]:
    """Load the local signing key, generating a new pair on first use."""
    if private_key_path.exists():
        return load_private_key(private_key_path), False
    private_key = generate_private_key()
    save_key_pair(private_key, private_key_path, public_key_path)
    return private_key, True


def _copy_and_hash_files(
    connection, incident_id: str, package_dir: Path
) -> list[dict[str, str | int]]:
    files_root = package_dir / FILES_DIR
    files_root.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, str | int]] = []
    for record in database.fetch_files(connection, incident_id):
        source = Path(record["absolute_path"])
        if not source.is_file():
            raise FileNotFoundError(
                f"evidence file missing on disk: {record['relative_path']}"
            )
        destination = files_root / record["relative_path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        entries.append(
            {
                "path": f"{FILES_DIR}/{record['relative_path']}",
                "source_path": record["absolute_path"],
                "media_type": record["media_type"],
                "size": record["bytes_size"],
                "hash_algorithm": HASH_ALGORITHM,
                "hash": hash_file(destination),
            }
        )
    return entries


def build_package(
    db_path: Path,
    incident_id: str,
    exporter_id: str,
    output_root: Path,
    private_key_path: Path,
    public_key_path: Path,
) -> PackageResult:
    """Generate a signed evidence package with a single invocation."""
    created_at = utc_now_iso()
    timestamp = created_at.replace(":", "").replace("-", "")
    package_name = f"evidence-{incident_id}-{timestamp}-{uuid.uuid4().hex[:8]}"
    package_dir = output_root / package_name
    package_dir.mkdir(parents=True, exist_ok=False)

    private_key, _created = ensure_signing_key(private_key_path, public_key_path)
    public_pem = public_key_to_pem(private_key.public_key()).decode("utf-8")

    with database.connect(db_path) as connection:
        incident = database.fetch_incident(connection, incident_id)
        timeline = database.fetch_timeline(connection, incident_id)
        sources = database.fetch_sources(connection, incident_id)
        exporter = database.fetch_exporter(connection, exporter_id)
        file_entries = _copy_and_hash_files(connection, incident_id, package_dir)

    manifest = {
        "manifest_version": 1,
        "package_name": package_name,
        "created_at": created_at,
        "incident": incident,
        "timeline": timeline,
        "source_configuration": sources,
        "exporter": {
            "id": exporter["id"],
            "name": exporter["name"],
            "team": exporter["team"],
            "email": exporter["email"],
        },
        "files": file_entries,
        "file_count": len(file_entries),
        "hash_algorithm": HASH_ALGORITHM,
        "signing_algorithm": SIGNING_ALGORITHM,
        "public_key_pem": public_pem,
    }

    manifest_bytes = canonical_json(manifest)
    manifest["manifest_self_hash"] = hash_bytes(manifest_bytes)
    manifest_path = package_dir / MANIFEST_NAME
    manifest_path.write_bytes(canonical_json(manifest))

    signature = sign(private_key, manifest_bytes)
    signature_path = package_dir / SIGNATURE_NAME
    signature_path.write_bytes(signature)

    verify_command = (
        "# Verify this evidence package (any replaced file fails verification):\n"
        f"evidence-pack verify {package_dir}\n"
        "# Or via the HTTP API:\n"
        f'curl -sS -X POST "http://127.0.0.1:8000/packages/verify" '
        f'-H "Content-Type: application/json" '
        f'-d \'{{"package_path": "{package_dir}"}}\'\n'
    )
    verify_path = package_dir / VERIFY_CMD_NAME
    verify_path.write_text(verify_command, encoding="utf-8")

    with database.connect(db_path) as connection:
        database.record_export(
            connection, incident_id, exporter_id, package_name, created_at
        )

    return PackageResult(
        package_dir=package_dir,
        manifest_path=manifest_path,
        signature_path=signature_path,
        verify_command_path=verify_path,
        file_count=len(file_entries),
    )
