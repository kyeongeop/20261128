"""Package-wide constants and canonical serialization helpers."""
from __future__ import annotations

import json
from typing import Any

MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.sig"
VERIFY_CMD_NAME = "VERIFY.txt"
FILES_DIR = "files"

SIGNING_ALGORITHM = "Ed25519"
HASH_ALGORITHM = "sha256"


def canonical_json(data: Any) -> bytes:
    """Deterministic JSON encoding used for hashing and signing.

    Sorting keys and avoiding whitespace makes the byte representation
    reproducible across machines and Python invocations.
    """
    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def pretty_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, indent=2)
