"""漏洞分诊工作台 FastAPI 入口。

运行: uvicorn app.main:app --reload
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException

from app import db
from app.reachability import VERDICTS, VulnFunction, analyze
from app.schemas import TriageDetail, TriageRequest, TriageSummary

DEFAULT_DB_PATH = "data/triage.db"


def _db_path() -> str:
    return os.environ.get("TRIAGE_DB_PATH", DEFAULT_DB_PATH)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    Path(_db_path()).parent.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(title="漏洞分诊工作台", version="0.1.0", lifespan=lifespan)


@app.get("/")
def index() -> dict:
    return {
        "service": "漏洞分诊工作台",
        "verdicts": list(VERDICTS),
        "note": "可达性结论仅依据源码调用图, 不依据包版本号",
        "endpoints": ["POST /triages", "GET /triages", "GET /triages/{id}"],
    }


@app.post("/triages", response_model=TriageDetail, status_code=201)
def create_triage(request: TriageRequest) -> dict:
    vulns = [
        VulnFunction(cve=v.cve, package=v.package, function=v.function)
        for v in request.vulnerabilities
    ]
    try:
        findings = analyze(request.source_root, request.entry_points, vulns)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    conn = db.connect(_db_path())
    try:
        triage_id = db.insert_triage(
            conn, request.source_root, request.entry_points
        )
        db.insert_findings(conn, triage_id, findings)
        detail = db.get_triage(conn, triage_id)
    finally:
        conn.close()
    assert detail is not None
    return detail


@app.get("/triages", response_model=list[TriageSummary])
def list_triages() -> list[dict]:
    conn = db.connect(_db_path())
    try:
        return db.list_triages(conn)
    finally:
        conn.close()


@app.get("/triages/{triage_id}", response_model=TriageDetail)
def get_triage(
    triage_id: int,
    verdict: Literal["reachable", "unreachable", "unknown"] | None = None,
) -> dict:
    conn = db.connect(_db_path())
    try:
        detail = db.get_triage(conn, triage_id, verdict=verdict)
    finally:
        conn.close()
    if detail is None:
        raise HTTPException(status_code=404, detail="分诊批次不存在")
    return detail
