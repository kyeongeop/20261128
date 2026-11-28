"""Read-only advisory endpoints for the triage workbench."""
from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from ..dependencies import get_connection
from ..repository import count_advisories, get_advisory, list_advisories

router = APIRouter(prefix="/advisories", tags=["advisories"])


@router.get("")
def list_endpoint(
    cve_id: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    conn: sqlite3.Connection = Depends(get_connection),
) -> dict[str, Any]:
    items = list_advisories(
        conn, cve_id=cve_id, severity=severity, limit=limit
    )
    return {"total": count_advisories(conn), "items": items}


@router.get("/{source}/{source_ref:path}")
def detail_endpoint(
    source: str,
    source_ref: str,
    conn: sqlite3.Connection = Depends(get_connection),
) -> dict[str, Any]:
    advisory = get_advisory(conn, source, source_ref)
    if advisory is None:
        raise HTTPException(status_code=404, detail="advisory not found")
    return advisory
