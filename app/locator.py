"""Stable source locators for timeline evidence links.

A locator pins an event to an exact position in a source file by recording
the line number, byte offset, a hash prefix of the line content, and a hash
prefix of the whole file at capture time. Verification is strict: any change
to the file invalidates the locator instead of guessing a similar position.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

HASH_PREFIX_LEN = 12


class LocatorError(Exception):
    """Raised when a locator cannot be captured (missing file, bad line)."""


@dataclass(frozen=True)
class Locator:
    file_path: str
    line_no: int
    byte_offset: int
    line_hash: str
    file_hash: str


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:HASH_PREFIX_LEN]


def _resolve(root: Path, file_path: str) -> Path:
    candidate = (root / file_path).resolve()
    root_resolved = root.resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise LocatorError(f"path escapes evidence root: {file_path}")
    return candidate


def capture(root: Path, file_path: str, line_no: int) -> tuple[Locator, str]:
    """Capture a locator for ``file_path:line_no`` under ``root``.

    Returns the locator and the exact line content (without newline).
    """
    path = _resolve(root, file_path)
    if not path.is_file():
        raise LocatorError(f"file not found: {file_path}")
    raw = path.read_bytes()
    lines = raw.splitlines(keepends=True)
    if line_no < 1 or line_no > len(lines):
        raise LocatorError(f"line {line_no} out of range (1..{len(lines)})")
    offset = sum(len(line) for line in lines[: line_no - 1])
    line_bytes = lines[line_no - 1]
    locator = Locator(
        file_path=file_path,
        line_no=line_no,
        byte_offset=offset,
        line_hash=_hash(line_bytes),
        file_hash=_hash(raw),
    )
    return locator, line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")


@dataclass(frozen=True)
class Verification:
    status: str  # "valid" | "stale"
    reason: str | None
    line_content: str | None
    current_file_hash: str | None


def verify(root: Path, locator: Locator) -> Verification:
    """Verify a locator against the current file state.

    Returns valid only when the file is byte-identical to capture time.
    Any modification yields "stale"; no fuzzy re-location is attempted.
    """
    path = _resolve(root, locator.file_path)
    if not path.is_file():
        return Verification("stale", "file_missing", None, None)
    raw = path.read_bytes()
    current_hash = _hash(raw)
    if current_hash != locator.file_hash:
        return Verification("stale", "file_changed", None, current_hash)
    lines = raw.splitlines(keepends=True)
    line_bytes = lines[locator.line_no - 1]
    if _hash(line_bytes) != locator.line_hash:
        return Verification("stale", "line_changed", None, current_hash)
    content = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
    return Verification("valid", None, content, current_hash)
