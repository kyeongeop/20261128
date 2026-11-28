"""Independent verification of signed evidence packages."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .config import (
    FILES_DIR,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    canonical_json,
)
from .hashing import hash_bytes, hash_file
from .signing import load_public_key_from_pem, verify


@dataclass
class VerificationResult:
    valid: bool
    package_name: str = ""
    checked_files: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "package_name": self.package_name,
            "checked_files": self.checked_files,
            "errors": self.errors,
        }


def _fail(result: VerificationResult, message: str) -> None:
    result.valid = False
    result.errors.append(message)


def verify_package(package_dir: Path) -> VerificationResult:
    """Recompute every hash and check the Ed25519 signature independently."""
    package_dir = package_dir.resolve()
    result = VerificationResult(valid=True)

    manifest_path = package_dir / MANIFEST_NAME
    signature_path = package_dir / SIGNATURE_NAME
    if not manifest_path.is_file():
        return VerificationResult(valid=False, errors=[f"missing {MANIFEST_NAME}"])
    if not signature_path.is_file():
        return VerificationResult(valid=False, errors=[f"missing {SIGNATURE_NAME}"])

    import json

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    result.package_name = str(manifest.get("package_name", package_dir.name))

    embedded_self_hash = manifest.pop("manifest_self_hash", None)
    manifest_bytes = canonical_json(manifest)
    if embedded_self_hash is not None:
        actual_self_hash = hash_bytes(manifest_bytes)
        if actual_self_hash != embedded_self_hash:
            _fail(result, "manifest self-hash mismatch: manifest was altered")

    try:
        public_key = load_public_key_from_pem(
            manifest["public_key_pem"].encode("utf-8")
        )
    except Exception as exc:  # noqa: BLE001 - surface any key parse failure
        return VerificationResult(
            valid=False,
            package_name=result.package_name,
            errors=[f"invalid embedded public key: {exc}"],
        )

    signature = signature_path.read_bytes()
    if not verify(public_key, signature, manifest_bytes):
        _fail(result, "Ed25519 signature verification failed")

    files_root = package_dir / FILES_DIR
    declared_paths: set[str] = set()
    for entry in manifest.get("files", []):
        relative = entry["path"]
        declared_paths.add(relative)
        target = package_dir / relative
        if not target.is_file():
            _fail(result, f"declared file missing: {relative}")
            continue
        actual_hash = hash_file(target, entry.get("hash_algorithm", "sha256"))
        if actual_hash != entry["hash"]:
            _fail(result, f"hash mismatch (file replaced or modified): {relative}")
        actual_size = target.stat().st_size
        if actual_size != entry["size"]:
            _fail(result, f"size mismatch: {relative}")
        result.checked_files += 1

    if files_root.is_dir():
        for actual in sorted(files_root.rglob("*")):
            if actual.is_file():
                relative = f"{FILES_DIR}/{actual.relative_to(files_root).as_posix()}"
                if relative not in declared_paths:
                    _fail(result, f"undeclared file present: {relative}")

    return result
