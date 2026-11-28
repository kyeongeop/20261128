"""Incident timeline API: events with permission-controlled evidence links."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import db, locator
from .locator import Locator
from .security import Principal, require

DEFAULT_DB = os.environ.get("TIMELINE_DB", "timeline.db")
DEFAULT_EVIDENCE_ROOT = os.environ.get("EVIDENCE_ROOT", "evidence_files")


class EvidenceIn(BaseModel):
    file_path: str
    line_no: int = Field(ge=1)


class EventIn(BaseModel):
    title: str
    detail: str = ""
    occurred_at: str
    evidence: list[EvidenceIn] = Field(default_factory=list)


def _evidence_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "event_id": row["event_id"],
        "file_path": row["file_path"],
        "line_no": row["line_no"],
        "byte_offset": row["byte_offset"],
        "line_hash": row["line_hash"],
        "file_hash": row["file_hash"],
        "created_at": row["created_at"],
    }


def _get_evidence_or_404(conn: sqlite3.Connection, evidence_id: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM evidence_links WHERE id = ?", (evidence_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="evidence link not found")
    return row


def create_app(db_path: str = DEFAULT_DB, evidence_root: str = DEFAULT_EVIDENCE_ROOT) -> FastAPI:
    db.init_db(db_path)
    app = FastAPI(title="Incident Timeline")
    app.state.db = db.connect(db_path)
    app.state.evidence_root = Path(evidence_root)

    @app.post("/events", status_code=201)
    def create_event(
        payload: EventIn,
        request: Request,
        principal: Principal = Depends(require("events:write")),
    ):
        conn: sqlite3.Connection = request.app.state.db
        root: Path = request.app.state.evidence_root
        captured = []
        for item in payload.evidence:
            try:
                loc, content = locator.capture(root, item.file_path, item.line_no)
            except locator.LocatorError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            captured.append((loc, content))
        cur = conn.execute(
            "INSERT INTO events (title, detail, occurred_at) VALUES (?, ?, ?)",
            (payload.title, payload.detail, payload.occurred_at),
        )
        event_id = cur.lastrowid
        for loc, content in captured:
            conn.execute(
                "INSERT INTO evidence_links (event_id, file_path, line_no,"
                " byte_offset, line_hash, file_hash, line_content)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (event_id, loc.file_path, loc.line_no, loc.byte_offset,
                 loc.line_hash, loc.file_hash, content),
            )
        conn.commit()
        return get_event(event_id, request, principal)

    @app.get("/events")
    def list_events(
        request: Request,
        principal: Principal = Depends(require("events:read")),
    ):
        conn: sqlite3.Connection = request.app.state.db
        rows = conn.execute(
            "SELECT * FROM events ORDER BY occurred_at, id"
        ).fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "detail": r["detail"],
                "occurred_at": r["occurred_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    @app.get("/events/{event_id}")
    def get_event(
        event_id: int,
        request: Request,
        principal: Principal = Depends(require("events:read")),
    ):
        conn: sqlite3.Connection = request.app.state.db
        row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="event not found")
        links = conn.execute(
            "SELECT * FROM evidence_links WHERE event_id = ? ORDER BY id",
            (event_id,),
        ).fetchall()
        return {
            "id": row["id"],
            "title": row["title"],
            "detail": row["detail"],
            "occurred_at": row["occurred_at"],
            "created_at": row["created_at"],
            "evidence": [_evidence_dict(link) for link in links],
        }

    @app.get("/evidence/{evidence_id}")
    def get_evidence(
        evidence_id: int,
        request: Request,
        principal: Principal = Depends(require("evidence:read")),
    ):
        conn: sqlite3.Connection = request.app.state.db
        return _evidence_dict(_get_evidence_or_404(conn, evidence_id))

    @app.get("/evidence/{evidence_id}/resolve")
    def resolve_evidence(
        evidence_id: int,
        request: Request,
        principal: Principal = Depends(require("evidence:read")),
    ):
        conn: sqlite3.Connection = request.app.state.db
        root: Path = request.app.state.evidence_root
        row = _get_evidence_or_404(conn, evidence_id)
        loc = Locator(
            file_path=row["file_path"],
            line_no=row["line_no"],
            byte_offset=row["byte_offset"],
            line_hash=row["line_hash"],
            file_hash=row["file_hash"],
        )
        result = locator.verify(root, loc)
        body = {
            **_evidence_dict(row),
            "status": result.status,
            "reason": result.reason,
            "current_file_hash": result.current_file_hash,
        }
        if result.status == "valid":
            body["line_content"] = result.line_content
            return body
        raise HTTPException(status_code=410, detail=body)

    return app


app = create_app()
