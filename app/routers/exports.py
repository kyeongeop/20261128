"""脱敏预览与导出接口（导出前脱敏）。"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from app import repositories, services
from app.dependencies import get_connection
from app.schemas import ExportOut, ExportSummary, PreviewOut

router = APIRouter(prefix="/incidents", tags=["exports"])


@router.get("/{incident_id}/redaction-preview", response_model=PreviewOut)
def redaction_preview(
    incident_id: str,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    preview = services.preview_incident(connection, incident_id)
    if preview is None:
        raise HTTPException(status_code=404, detail="事件不存在")
    return preview


@router.post("/{incident_id}/exports", response_model=ExportOut, status_code=201)
def create_export(
    incident_id: str,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    record = services.export_incident(connection, incident_id)
    if record is None:
        raise HTTPException(status_code=404, detail="事件不存在")
    return record


@router.get("/{incident_id}/exports", response_model=list[ExportSummary])
def list_exports(
    incident_id: str,
    connection: sqlite3.Connection = Depends(get_connection),
) -> list[dict]:
    if repositories.get_incident_payload(connection, incident_id) is None:
        raise HTTPException(status_code=404, detail="事件不存在")
    return repositories.list_exports(connection, incident_id)


@router.get("/{incident_id}/exports/{export_id}", response_model=ExportOut)
def get_export(
    incident_id: str,
    export_id: int,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    record = repositories.get_export(connection, export_id)
    if record is None or record["incident_id"] != incident_id:
        raise HTTPException(status_code=404, detail="导出不存在")
    return record
