"""Vulnerability case endpoints, policy preview and recalculation."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from ..db import get_db
from ..enums import VulnStatus
from ..policy import cases, recalc
from ..policy.engine import PolicyEngine
from ..schemas import (
    PolicyMeta,
    PolicyPreviewRequest,
    RecalcRequest,
    VulnCreate,
    VulnStatusUpdate,
)
from ..timeutil import utcnow_iso

router = APIRouter(prefix="/api", tags=["vulnerabilities"])


@router.get("/policy/meta", response_model=PolicyMeta)
def policy_meta(conn: sqlite3.Connection = Depends(get_db)):
    row = conn.execute(
        "SELECT policy_version, updated_at FROM policy_meta WHERE id = 1"
    ).fetchone()
    return dict(row)


@router.post("/policy/preview")
def preview_policy(
    payload: PolicyPreviewRequest, conn: sqlite3.Connection = Depends(get_db)
):
    data = payload.model_dump()
    anchor = data.get("anchor_at") or utcnow_iso()
    try:
        evaluation = PolicyEngine(conn).evaluate(
            reachability=data["reachability"].value,
            asset_exposure=data["asset_exposure"].value,
            data_level=data["data_level"].value,
            anchor_at=anchor,
            exception_ids=data["exception_ids"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return evaluation.to_response()


@router.get("/vulnerabilities")
def list_vulnerabilities(
    status: VulnStatus | None = None,
    conn: sqlite3.Connection = Depends(get_db),
):
    return cases.list_cases(
        conn, status.value if status else None
    )


@router.post("/vulnerabilities", status_code=201)
def create_vulnerability(
    payload: VulnCreate, conn: sqlite3.Connection = Depends(get_db)
):
    data = payload.model_dump()
    data["reachability"] = payload.reachability.value
    data["asset_exposure"] = payload.asset_exposure.value
    data["data_level"] = payload.data_level.value
    data["status"] = payload.status.value
    try:
        return cases.create_case(conn, data)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail=f"external_id 已存在：{exc}"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/vulnerabilities/{case_id}")
def get_vulnerability(case_id: int, conn: sqlite3.Connection = Depends(get_db)):
    case = cases.get_case(conn, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"案件 {case_id} 不存在")
    return case


@router.patch("/vulnerabilities/{case_id}/status")
def update_status(
    case_id: int,
    payload: VulnStatusUpdate,
    conn: sqlite3.Connection = Depends(get_db),
):
    if cases.get_case(conn, case_id) is None:
        raise HTTPException(status_code=404, detail=f"案件 {case_id} 不存在")
    conn.execute(
        "UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE id = ?",
        (payload.status.value, utcnow_iso(), case_id),
    )
    return cases.get_case(conn, case_id)


@router.get("/vulnerabilities/{case_id}/history")
def get_history(case_id: int, conn: sqlite3.Connection = Depends(get_db)):
    if cases.get_case(conn, case_id) is None:
        raise HTTPException(status_code=404, detail=f"案件 {case_id} 不存在")
    return recalc.list_history(conn, case_id)


@router.post("/recalculations", status_code=202)
def create_recalculation(
    payload: RecalcRequest, conn: sqlite3.Connection = Depends(get_db)
):
    data = payload.model_dump(exclude_unset=True)
    if data.get("vulnerability_ids") is not None:
        if not data["vulnerability_ids"]:
            raise HTTPException(
                status_code=400, detail="vulnerability_ids 不能为空列表"
            )
        found = {
            row["id"]
            for row in conn.execute(
                "SELECT id FROM vulnerabilities WHERE id IN ({})".format(
                    ",".join("?" * len(data["vulnerability_ids"]))
                ),
                data["vulnerability_ids"],
            ).fetchall()
        }
        missing = sorted(set(data["vulnerability_ids"]) - found)
        if missing:
            raise HTTPException(
                status_code=404, detail=f"案件不存在：{missing}"
            )
    try:
        return recalc.recalculate(
            conn,
            reason=data.get("reason", ""),
            status_filter=data["status"].value if data.get("status") else None,
            vulnerability_ids=data.get("vulnerability_ids"),
            include_terminal=data.get("include_terminal", False),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/recalculations")
def list_recalculations(conn: sqlite3.Connection = Depends(get_db)):
    return recalc.list_batches(conn)
