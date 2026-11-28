"""Endpoints that trigger vulnerability advisory imports."""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from ..dependencies import get_connection, _settings
from ..importers.registry import default_importers, import_path

router = APIRouter(prefix="/imports", tags=["imports"])


class DirectoryImportRequest(BaseModel):
    path: str


@router.post("/directory")
def import_directory(
    request: DirectoryImportRequest,
    conn: sqlite3.Connection = Depends(get_connection),
) -> dict:
    target = Path(request.path)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"path not found: {target}")
    report = import_path(conn, target)
    return report.as_dict()


@router.post("/fixtures")
def import_bundled_fixtures(
    conn: sqlite3.Connection = Depends(get_connection),
) -> dict:
    """Import every sample source shipped under ``fixtures/sources``."""
    fixture_dir = _settings().fixture_dir
    if not fixture_dir.exists():
        raise HTTPException(status_code=404, detail="fixture directory missing")
    return import_path(conn, fixture_dir).as_dict()


@router.post("/upload")
async def upload_file(
    request: Request,
    filename: str,
    conn: sqlite3.Connection = Depends(get_connection),
) -> dict:
    """Import one source file streamed as the raw request body.

    The original file name is passed via the ``filename`` query parameter so
    the importer can select a parser from its suffix.
    """
    suffix = Path(filename).suffix.lower()
    importers = default_importers()
    if not any(suffix in imp.suffixes for imp in importers):
        raise HTTPException(
            status_code=415, detail=f"unsupported file type: {suffix or 'none'}"
        )
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(await request.body())
        tmp_path = Path(tmp.name)
    try:
        report = import_path(conn, tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    if report.errors:
        raise HTTPException(status_code=422, detail=report.errors)
    return report.as_dict()
