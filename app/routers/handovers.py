"""案件交接清单路由。"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlite3 import Connection

from app.database import get_db
from app.deps import current_analyst_id
from app.schemas import (
    HandoverCreate,
    HandoverEntryOut,
    HandoverOut,
    NoteCreate,
    NoteOut,
)
from app.services import (
    append_note,
    confirm_handover,
    create_handover,
    refresh_handover_entries,
    require_case_access,
    require_case_owner,
)

router = APIRouter(tags=["handovers"])


def _serialize(conn: Connection, handover_id: int) -> dict:
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    entries = conn.execute(
        "SELECT * FROM handover_entries WHERE handover_id = ? ORDER BY sort_order, id",
        (handover_id,),
    ).fetchall()
    notes = conn.execute(
        "SELECT * FROM handover_notes WHERE handover_id = ? ORDER BY id",
        (handover_id,),
    ).fetchall()
    return {
        "id": handover["id"],
        "case_id": handover["case_id"],
        "outgoing_analyst_id": handover["outgoing_analyst_id"],
        "incoming_analyst_id": handover["incoming_analyst_id"],
        "status": handover["status"],
        "created_at": handover["created_at"],
        "confirmed_at": handover["confirmed_at"],
        "entries": [HandoverEntryOut.model_validate(row).model_dump() for row in entries],
        "notes": [NoteOut.model_validate(row).model_dump() for row in notes],
    }


@router.post(
    "/cases/{case_id}/handovers",
    response_model=HandoverOut,
    status_code=201,
)
def initiate_handover(
    case_id: int,
    payload: HandoverCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    handover = create_handover(
        conn, case_id, analyst_id, payload.incoming_analyst_id
    )
    return _serialize(conn, handover["id"])


@router.get("/cases/{case_id}/handovers", response_model=list[HandoverOut])
def list_case_handovers(
    case_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_case_access(conn, case_id, analyst_id)
    rows = conn.execute(
        "SELECT id FROM handovers WHERE case_id = ? ORDER BY id", (case_id,)
    ).fetchall()
    return [_serialize(conn, row["id"]) for row in rows]


@router.get(
    "/cases/{case_id}/handovers/{handover_id}", response_model=HandoverOut
)
def read_handover(
    case_id: int,
    handover_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    if handover["case_id"] != case_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    require_case_access(conn, case_id, analyst_id)
    return _serialize(conn, handover_id)


@router.post(
    "/cases/{case_id}/handovers/{handover_id}/refresh",
    response_model=HandoverOut,
)
def refresh_handover(
    case_id: int,
    handover_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    if handover["case_id"] != case_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    # 仅当前案件负责人（交接发起人）可以刷新清单。
    require_case_owner(conn, handover["case_id"], analyst_id)
    refresh_handover_entries(conn, handover)
    return _serialize(conn, handover_id)


@router.post(
    "/cases/{case_id}/handovers/{handover_id}/notes",
    response_model=NoteOut,
    status_code=201,
)
def add_note(
    case_id: int,
    handover_id: int,
    payload: NoteCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None or handover["case_id"] != case_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    return append_note(conn, handover_id, analyst_id, payload.content)


@router.post(
    "/cases/{case_id}/handovers/{handover_id}/confirm",
    response_model=HandoverOut,
)
def confirm(
    case_id: int,
    handover_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None or handover["case_id"] != case_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="交接单不存在")
    handover = confirm_handover(conn, handover_id, analyst_id)
    # confirm_handover 已在事务内重建权限说明，手写备注不受影响。
    return _serialize(conn, handover["id"])
