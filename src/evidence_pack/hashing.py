"""Content hashing helpers used for tamper detection."""
from __future__ import annotations

import hashlib
from pathlib import Path

from .config import HASH_ALGORITHM

_CHUNK_SIZE = 1024 * 1024


def hash_bytes(data: bytes, algorithm: str = HASH_ALGORITHM) -> str:
    digest = hashlib.new(algorithm)
    digest.update(data)
    return digest.hexdigest()


def hash_file(path: Path, algorithm: str = HASH_ALGORITHM) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()
