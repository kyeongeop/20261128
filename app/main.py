"""Vulnerability triage workbench: multi-alias case merge API."""
from __future__ import annotations

import json
import os
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import service
from .aliases import candidate_groups
from .db import connect, init_db

DEFAULT_DB_PATH = os.environ.get("APP_DB_PATH", "workbench.db")


class AliasIn(BaseModel):
    alias: str
    source: str


class ObservationIn(BaseModel):
    source: str
    description: str
    evidence: list[Any] = Field(default_factory=list)


class CaseCreate(BaseModel):
    title: str
    assignee: str | None = None
    aliases: list[AliasIn] = Field(default_factory=list)
    observations: list[ObservationIn] = Field(default_factory=list)


class CommentCreate(BaseModel):
    author: str
    body: str


class MergeCreate(BaseModel):
    primary_case_id: int
    case_ids: list[int]
    reason: str = ""
    created_by: str


class DecisionIn(BaseModel):
    decided_by: str


class SplitIn(BaseModel):
    split_by: str


def create_app(db_path: str = DEFAULT_DB_PATH) -> FastAPI:
    app = FastAPI(title="Vuln Triage Workbench")
    conn = connect(db_path)
    init_db(conn)
    app.state.conn = conn

    def get_conn(request: Request):
        return request.app.state.conn

    @app.post("/cases", status_code=201)
    def create_case(body: CaseCreate, db=Depends(get_conn)):
        cur = db.execute(
            "INSERT INTO cases (title, assignee) VALUES (?, ?)",
            (body.title, body.assignee),
        )
        case_id = cur.lastrowid
        for alias in body.aliases:
            db.execute(
                "INSERT OR IGNORE INTO case_aliases (case_id, alias, source) "
                "VALUES (?, ?, ?)",
                (case_id, alias.alias, alias.source),
            )
        for obs in body.observations:
            db.execute(
                "INSERT INTO source_observations "
                "(case_id, source, description, evidence) VALUES (?, ?, ?, ?)",
                (case_id, obs.source, obs.description, json.dumps(obs.evidence)),
            )
        db.execute(
            "INSERT INTO assignee_history (case_id, assignee, reason) "
            "VALUES (?, ?, 'created')",
            (case_id, body.assignee),
        )
        db.commit()
        return service.case_payload(db, case_id)

    @app.get("/cases/{case_id}")
    def get_case(case_id: int, db=Depends(get_conn)):
        try:
            payload = service.case_payload(db, case_id)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))
        if payload["status"] == "open":
            members = db.execute(
                "SELECT id FROM cases WHERE merged_into = ?", (case_id,)
            ).fetchall()
            if members:
                payload["merged_cases"] = [
                    service.case_payload(db, m["id"]) for m in members
                ]
        return payload

    @app.post("/cases/{case_id}/aliases", status_code=201)
    def add_alias(case_id: int, body: AliasIn, db=Depends(get_conn)):
        try:
            service.get_case(db, case_id)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))
        db.execute(
            "INSERT OR IGNORE INTO case_aliases (case_id, alias, source) "
            "VALUES (?, ?, ?)",
            (case_id, body.alias, body.source),
        )
        db.commit()
        return service.case_payload(db, case_id)

    @app.post("/cases/{case_id}/comments", status_code=201)
    def add_comment(case_id: int, body: CommentCreate, db=Depends(get_conn)):
        try:
            service.get_case(db, case_id)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))
        cur = db.execute(
            "INSERT INTO comments (case_id, author, body) VALUES (?, ?, ?)",
            (case_id, body.author, body.body),
        )
        db.commit()
        return {"id": cur.lastrowid, "case_id": case_id}

    @app.get("/merge-candidates")
    def list_candidates(db=Depends(get_conn)):
        return {"groups": candidate_groups(db)}

    @app.get("/merge-preview")
    def preview(case_ids: str, db=Depends(get_conn)):
        ids = [int(x) for x in case_ids.split(",") if x.strip()]
        if len(ids) < 2:
            raise HTTPException(400, "need at least two case ids")
        try:
            return service.merge_preview(db, ids)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))

    @app.post("/merges", status_code=201)
    def propose_merge(body: MergeCreate, db=Depends(get_conn)):
        if body.primary_case_id in body.case_ids:
            raise HTTPException(400, "primary case must not be in case_ids")
        if not body.case_ids:
            raise HTTPException(400, "case_ids must not be empty")
        try:
            service.get_case(db, body.primary_case_id)
            for cid in body.case_ids:
                service.get_case(db, cid)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))
        cur = db.execute(
            "INSERT INTO merge_proposals (primary_case_id, reason, created_by) "
            "VALUES (?, ?, ?)",
            (body.primary_case_id, body.reason, body.created_by),
        )
        proposal_id = cur.lastrowid
        for cid in body.case_ids:
            db.execute(
                "INSERT INTO merge_proposal_members (proposal_id, case_id) "
                "VALUES (?, ?)",
                (proposal_id, cid),
            )
        db.commit()
        return {"id": proposal_id, "status": "pending"}

    @app.post("/merges/{proposal_id}/confirm")
    def confirm(proposal_id: int, body: DecisionIn, db=Depends(get_conn)):
        try:
            return service.confirm_merge(db, proposal_id, body.decided_by)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))
        except service.ConflictError as exc:
            raise HTTPException(409, str(exc))

    @app.post("/merges/{proposal_id}/reject")
    def reject(proposal_id: int, body: DecisionIn, db=Depends(get_conn)):
        row = db.execute(
            "SELECT status FROM merge_proposals WHERE id = ?", (proposal_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(404, f"merge proposal {proposal_id} not found")
        if row["status"] != "pending":
            raise HTTPException(409, f"proposal already {row['status']}")
        db.execute(
            "UPDATE merge_proposals SET status = 'rejected', decided_by = ?, "
            "decided_at = datetime('now') WHERE id = ?",
            (body.decided_by, proposal_id),
        )
        db.commit()
        return {"id": proposal_id, "status": "rejected"}

    @app.post("/cases/{case_id}/split")
    def split(case_id: int, body: SplitIn, db=Depends(get_conn)):
        try:
            return service.split_merge(db, case_id, body.split_by)
        except service.NotFoundError as exc:
            raise HTTPException(404, str(exc))

    return app


app = create_app()
