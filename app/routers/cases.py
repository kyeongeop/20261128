"""分析员、案件及案件内资源（事件 / 假设 / 证据）路由。"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlite3 import Connection

from app.database import get_db
from app.deps import current_analyst_id
from app.schemas import (
    AnalystCreate,
    AnalystOut,
    CaseCreate,
    CaseOut,
    EvidenceCreate,
    EvidenceOut,
    EventCreate,
    EventOut,
    HypothesisCreate,
    HypothesisOut,
    StatusUpdate,
)
from app.services import (
    get_case,
    require_analyst,
    require_case_access,
    require_case_owner,
)

router = APIRouter()


@router.post("/analysts", response_model=AnalystOut, status_code=201, tags=["analysts"])
def create_analyst(payload: AnalystCreate, conn: Connection = Depends(get_db)):
    cur = conn.execute(
        "INSERT INTO analysts (username, display_name) VALUES (?, ?)",
        (payload.username, payload.display_name),
    )
    return conn.execute("SELECT * FROM analysts WHERE id = ?", (cur.lastrowid,)).fetchone()


@router.get("/analysts", response_model=list[AnalystOut], tags=["analysts"])
def list_analysts(conn: Connection = Depends(get_db)):
    return conn.execute("SELECT * FROM analysts ORDER BY id").fetchall()


@router.post("/cases", response_model=CaseOut, status_code=201, tags=["cases"])
def create_case(
    payload: CaseCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_analyst(conn, analyst_id)
    cur = conn.execute(
        "INSERT INTO cases (title, description, owner_id) VALUES (?, ?, ?)",
        (payload.title, payload.description, analyst_id),
    )
    case_id = cur.lastrowid
    conn.execute(
        "INSERT INTO case_members (case_id, analyst_id, role) VALUES (?, ?, 'owner')",
        (case_id, analyst_id),
    )
    return get_case(conn, case_id)


@router.get("/cases", response_model=list[CaseOut], tags=["cases"])
def list_cases(
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_analyst(conn, analyst_id)
    return conn.execute(
        """
        SELECT c.* FROM cases c
        JOIN case_members m ON m.case_id = c.id
        WHERE m.analyst_id = ? ORDER BY c.id
        """,
        (analyst_id,),
    ).fetchall()


@router.get("/cases/{case_id}", response_model=CaseOut, tags=["cases"])
def read_case(
    case_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_case_access(conn, case_id, analyst_id)
    return get_case(conn, case_id)


def _insert_resource(
    conn: Connection,
    table: str,
    columns: tuple[str, ...],
    values: tuple,
    case_id: int,
    analyst_id: int,
):
    require_case_owner(conn, case_id, analyst_id)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    return conn.execute(f"SELECT * FROM {table} WHERE id = ?", (cur.lastrowid,)).fetchone()


@router.post(
    "/cases/{case_id}/events",
    response_model=EventOut,
    status_code=201,
    tags=["timeline"],
)
def create_event(
    case_id: int,
    payload: EventCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _insert_resource(
        conn,
        "events",
        ("case_id", "title", "description", "occurred_at", "status", "created_by"),
        (
            case_id,
            payload.title,
            payload.description,
            payload.occurred_at,
            payload.status,
            analyst_id,
        ),
        case_id,
        analyst_id,
    )


@router.get(
    "/cases/{case_id}/events",
    response_model=list[EventOut],
    tags=["timeline"],
)
def list_events(
    case_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_case_access(conn, case_id, analyst_id)
    return conn.execute(
        "SELECT * FROM events WHERE case_id = ? ORDER BY occurred_at, id",
        (case_id,),
    ).fetchall()


_STATUS_CONSTRAINTS = {
    "events": ("event", ("unconfirmed", "confirmed")),
    "hypotheses": ("hypothesis", ("open", "in_progress", "completed", "rejected")),
    "evidence": ("evidence item", ("pending", "collected")),
}


def _update_status(
    conn: Connection,
    table: str,
    case_id: int,
    resource_id: int,
    new_status: str,
    analyst_id: int,
) -> dict:
    require_case_owner(conn, case_id, analyst_id)
    label, allowed = _STATUS_CONSTRAINTS[table]
    if new_status not in allowed:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=422,
            detail=f"{label} 状态必须是 {allowed} 之一",
        )
    row = conn.execute(
        f"SELECT * FROM {table} WHERE id = ? AND case_id = ?",
        (resource_id, case_id),
    ).fetchone()
    if row is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail=f"{label}不存在")
    conn.execute(
        f"UPDATE {table} SET status = ? WHERE id = ?", (new_status, resource_id)
    )
    return conn.execute(
        f"SELECT * FROM {table} WHERE id = ?", (resource_id,)
    ).fetchone()


@router.patch(
    "/cases/{case_id}/events/{event_id}/status",
    response_model=EventOut,
    tags=["timeline"],
)
def update_event_status(
    case_id: int,
    event_id: int,
    payload: StatusUpdate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _update_status(
        conn, "events", case_id, event_id, payload.status, analyst_id
    )


@router.post(
    "/cases/{case_id}/hypotheses",
    response_model=HypothesisOut,
    status_code=201,
    tags=["hypotheses"],
)
def create_hypothesis(
    case_id: int,
    payload: HypothesisCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _insert_resource(
        conn,
        "hypotheses",
        ("case_id", "statement", "status", "created_by"),
        (case_id, payload.statement, payload.status, analyst_id),
        case_id,
        analyst_id,
    )


@router.get(
    "/cases/{case_id}/hypotheses",
    response_model=list[HypothesisOut],
    tags=["hypotheses"],
)
def list_hypotheses(
    case_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_case_access(conn, case_id, analyst_id)
    return conn.execute(
        "SELECT * FROM hypotheses WHERE case_id = ? ORDER BY id", (case_id,)
    ).fetchall()


@router.patch(
    "/cases/{case_id}/hypotheses/{hypothesis_id}/status",
    response_model=HypothesisOut,
    tags=["hypotheses"],
)
def update_hypothesis_status(
    case_id: int,
    hypothesis_id: int,
    payload: StatusUpdate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _update_status(
        conn, "hypotheses", case_id, hypothesis_id, payload.status, analyst_id
    )


@router.post(
    "/cases/{case_id}/evidence",
    response_model=EvidenceOut,
    status_code=201,
    tags=["evidence"],
)
def create_evidence(
    case_id: int,
    payload: EvidenceCreate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _insert_resource(
        conn,
        "evidence",
        ("case_id", "name", "description", "status", "created_by"),
        (case_id, payload.name, payload.description, payload.status, analyst_id),
        case_id,
        analyst_id,
    )


@router.get(
    "/cases/{case_id}/evidence",
    response_model=list[EvidenceOut],
    tags=["evidence"],
)
def list_evidence(
    case_id: int,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    require_case_access(conn, case_id, analyst_id)
    return conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case_id,)
    ).fetchall()


@router.patch(
    "/cases/{case_id}/evidence/{evidence_id}/status",
    response_model=EvidenceOut,
    tags=["evidence"],
)
def update_evidence_status(
    case_id: int,
    evidence_id: int,
    payload: StatusUpdate,
    conn: Connection = Depends(get_db),
    analyst_id: int = Depends(current_analyst_id),
):
    return _update_status(
        conn, "evidence", case_id, evidence_id, payload.status, analyst_id
    )
