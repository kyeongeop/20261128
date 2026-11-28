from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_ROOT = REPO_ROOT / "samples" / "demo_app"


@pytest.fixture()
def sample_root() -> Path:
    return SAMPLE_ROOT


@pytest.fixture()
def sample_vulns() -> list[dict]:
    raw = (REPO_ROOT / "samples" / "vulnerabilities.json").read_text(
        encoding="utf-8"
    )
    return json.loads(raw)
