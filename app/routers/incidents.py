"""事件时间线的增查接口。"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, status

from app import repositories
from app.dependencies import get_connection
from app.schemas import IncidentIn, IncidentOut

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    body: IncidentIn,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    repositories.upsert_incident(
        connection,
        incident_id=body.incident_id,
        title=body.title,
        severity=body.severity,
        payload=body.payload,
    )
    row = connection.execute(
        "SELECT incident_id, title, severity, created_at "
        "FROM incidents WHERE incident_id = ?",
        (body.incident_id,),
    ).fetchone()
    return dict(row)


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    connection: sqlite3.Connection = Depends(get_connection),
) -> list[dict]:
    return repositories.list_incidents(connection)


@router.get("/{incident_id}/raw")
def get_raw_incident(
    incident_id: str,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    payload = repositories.get_incident_payload(connection, incident_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="事件不存在")
    return {"incident_id": incident_id, "payload": payload}
