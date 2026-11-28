from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

FIXTURES = ROOT / "fixtures"
SEED_PATH = FIXTURES / "seed.json"
TEST_PRIVATE_KEY = FIXTURES / "keys" / "test_private.pem"
TEST_PUBLIC_KEY = FIXTURES / "keys" / "test_public.pem"

INCIDENT_ID = "INC-2026-1127-01"
EXPORTER_ID = "EMP-1042"


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture()
def db_path(workspace: Path) -> Path:
    from evidence_pack.seed import seed_from_file

    database = workspace / "incident.sqlite3"
    seed_from_file(database, SEED_PATH)
    return database


@pytest.fixture()
def key_paths(workspace: Path) -> tuple[Path, Path]:
    private_target = workspace / "keys" / "private.pem"
    public_target = workspace / "keys" / "public.pem"
    private_target.parent.mkdir(parents=True, exist_ok=True)
    private_target.write_bytes(TEST_PRIVATE_KEY.read_bytes())
    public_target.write_bytes(TEST_PUBLIC_KEY.read_bytes())
    return private_target, public_target


@pytest.fixture()
def built_package(db_path: Path, key_paths: tuple[Path, Path], workspace: Path) -> Path:
    from evidence_pack.packager import build_package

    private_key, public_key = key_paths
    result = build_package(
        db_path=db_path,
        incident_id=INCIDENT_ID,
        exporter_id=EXPORTER_ID,
        output_root=workspace / "out",
        private_key_path=private_key,
        public_key_path=public_key,
    )
    return result.package_dir
