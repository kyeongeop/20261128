"""Application configuration."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class Settings:
    db_path: Path = Path(
        os.environ.get("VULN_DB_PATH", Path(__file__).resolve().parent.parent / "vuln_triage.db")
    )
    fixture_dir: Path = Path(
        os.environ.get(
            "VULN_FIXTURE_DIR",
            Path(__file__).resolve().parent.parent / "fixtures" / "sources",
        )
    )


def get_settings() -> Settings:
    return Settings()
