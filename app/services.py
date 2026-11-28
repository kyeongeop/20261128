"""领域服务：权限、交接清单生成与交接确认。"""

from __future__ import annotations

import sqlite3

from fastapi import HTTPException, status


SECTION_UNCONFIRMED_EVENT = "unconfirmed_event"
SECTION_OPEN_HYPOTHESIS = "open_hypothesis"
SECTION_PENDING_EVIDENCE = "pending_evidence"
SECTION_PERMISSION_NOTE = "permission_note"

OPEN_HYPOTHESIS_STATUSES = ("open", "in_progress")


def require_analyst(conn: sqlite3.Connection, analyst_id: int) -> sqlite3.Row:
    analyst = conn.execute(
        "SELECT * FROM analysts WHERE id = ?", (analyst_id,)
    ).fetchone()
    if analyst is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="X-Analyst-Id 指向的分析员不存在",
        )
    return analyst


def get_case(conn: sqlite3.Connection, case_id: int) -> sqlite3.Row:
    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise HTTPException(status_code=404, detail="案件不存在")
    return case


def get_member_role(
    conn: sqlite3.Connection, case_id: int, analyst_id: int
) -> str | None:
    row = conn.execute(
        "SELECT role FROM case_members WHERE case_id = ? AND analyst_id = ?",
        (case_id, analyst_id),
    ).fetchone()
    return row["role"] if row else None


def require_case_access(
    conn: sqlite3.Connection, case_id: int, analyst_id: int
) -> str:
    """案件成员均可读；非成员 403。"""
    require_analyst(conn, analyst_id)
    role = get_member_role(conn, case_id, analyst_id)
    if role is None:
        raise HTTPException(status_code=403, detail="无权访问该案件")
    return role


def require_case_owner(
    conn: sqlite3.Connection, case_id: int, analyst_id: int
) -> None:
    role = require_case_access(conn, case_id, analyst_id)
    if role != "owner":
        raise HTTPException(status_code=403, detail="仅案件负责人可执行该操作")


def _permission_entries(
    conn: sqlite3.Connection,
    case_id: int,
    outgoing_id: int,
    incoming_id: int,
) -> list[tuple[str, str, int | None, str]]:
    members = conn.execute(
        """
        SELECT a.id, a.username, a.display_name, m.role
        FROM case_members m JOIN analysts a ON a.id = m.analyst_id
        WHERE m.case_id = ?
        ORDER BY m.role DESC, a.id
        """,
        (case_id,),
    ).fetchall()
    entries: list[tuple[str, str, int | None, str]] = []
    for member in members:
        marker = "（交接发起人）" if member["id"] == outgoing_id else ""
        if member["id"] == incoming_id:
            marker = "（接手人）"
        entries.append(
            (
                SECTION_PERMISSION_NOTE,
                "case_member",
                member["id"],
                f"分析员 {member['display_name']}（{member['username']}）"
                f"当前角色：{_role_label(member['role'])}{marker}。",
            )
        )
    entries.append(
        (
            SECTION_PERMISSION_NOTE,
            "handover_rule",
            None,
            "接手人确认交接后将成为案件负责人（读写权限）；"
            "原负责人保留只读访问，不能再修改案件数据。",
        )
    )
    return entries


def _role_label(role: str) -> str:
    return {"owner": "负责人（读写）", "readonly": "只读成员"}.get(role, role)


def build_checklist_entries(
    conn: sqlite3.Connection,
    case_id: int,
    outgoing_id: int,
    incoming_id: int,
) -> list[tuple[str, str, int | None, str]]:
    """从案件当前数据派生四类清单条目。

    返回 (section, ref_type, ref_id, content) 元组列表，按分区排序。
    """
    entries: list[tuple[str, str, int | None, str]] = []

    for event in conn.execute(
        "SELECT * FROM events WHERE case_id = ? AND status = 'unconfirmed' "
        "ORDER BY occurred_at, id",
        (case_id,),
    ).fetchall():
        entries.append(
            (
                SECTION_UNCONFIRMED_EVENT,
                "event",
                event["id"],
                f"未确认事件：{event['title']}（发生时间 {event['occurred_at']}）",
            )
        )

    placeholders = ",".join("?" for _ in OPEN_HYPOTHESIS_STATUSES)
    for hypothesis in conn.execute(
        f"SELECT * FROM hypotheses WHERE case_id = ? AND status IN ({placeholders}) "
        f"ORDER BY id",
        (case_id, *OPEN_HYPOTHESIS_STATUSES),
    ).fetchall():
        label = "进行中" if hypothesis["status"] == "in_progress" else "待处理"
        entries.append(
            (
                SECTION_OPEN_HYPOTHESIS,
                "hypothesis",
                hypothesis["id"],
                f"未完成假设（{label}）：{hypothesis['statement']}",
            )
        )

    for item in conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? AND status = 'pending' ORDER BY id",
        (case_id,),
    ).fetchall():
        entries.append(
            (
                SECTION_PENDING_EVIDENCE,
                "evidence",
                item["id"],
                f"待补证据：{item['name']}"
                + (f"——{item['description']}" if item["description"] else ""),
            )
        )

    entries.extend(
        _permission_entries(conn, case_id, outgoing_id, incoming_id)
    )
    return entries


def rebuild_handover_entries(
    conn: sqlite3.Connection, handover: sqlite3.Row
) -> None:
    """重建交接清单条目（内部使用，不校验状态）。

    只删除并重建 handover_entries；handover_notes 是只追加表，
    本函数及其调用链永远不会对其执行 UPDATE/DELETE。
    """
    conn.execute(
        "DELETE FROM handover_entries WHERE handover_id = ?", (handover["id"],)
    )
    rows = build_checklist_entries(
        conn,
        handover["case_id"],
        handover["outgoing_analyst_id"],
        handover["incoming_analyst_id"],
    )
    for order, (section, ref_type, ref_id, content) in enumerate(rows):
        conn.execute(
            "INSERT INTO handover_entries "
            "(handover_id, section, ref_type, ref_id, content, sort_order) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (handover["id"], section, ref_type, ref_id, content, order),
        )


def refresh_handover_entries(
    conn: sqlite3.Connection, handover: sqlite3.Row
) -> None:
    """手动刷新：仅 draft 状态允许，确认后的清单冻结。"""
    if handover["status"] != "draft":
        raise HTTPException(status_code=409, detail="交接已确认，清单不可再刷新")
    rebuild_handover_entries(conn, handover)


def create_handover(
    conn: sqlite3.Connection,
    case_id: int,
    outgoing_analyst_id: int,
    incoming_analyst_id: int,
) -> sqlite3.Row:
    require_case_owner(conn, case_id, outgoing_analyst_id)
    require_analyst(conn, incoming_analyst_id)
    if outgoing_analyst_id == incoming_analyst_id:
        raise HTTPException(status_code=400, detail="不能向自己发起交接")

    active = conn.execute(
        "SELECT id FROM handovers WHERE case_id = ? AND status = 'draft'",
        (case_id,),
    ).fetchone()
    if active is not None:
        raise HTTPException(status_code=409, detail="该案件已有进行中的交接单")

    cur = conn.execute(
        "INSERT INTO handovers "
        "(case_id, outgoing_analyst_id, incoming_analyst_id) VALUES (?, ?, ?)",
        (case_id, outgoing_analyst_id, incoming_analyst_id),
    )
    handover_id = cur.lastrowid

    # 接手人在确认前先以只读身份加入案件，保证其可以查看清单并确认。
    if get_member_role(conn, case_id, incoming_analyst_id) is None:
        conn.execute(
            "INSERT INTO case_members (case_id, analyst_id, role) VALUES (?, ?, 'readonly')",
            (case_id, incoming_analyst_id),
        )

    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    rebuild_handover_entries(conn, handover)
    return conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()


def confirm_handover(
    conn: sqlite3.Connection, handover_id: int, analyst_id: int
) -> sqlite3.Row:
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None:
        raise HTTPException(status_code=404, detail="交接单不存在")
    require_analyst(conn, analyst_id)
    if handover["status"] == "confirmed":
        raise HTTPException(status_code=409, detail="交接单已确认")
    if analyst_id != handover["incoming_analyst_id"]:
        raise HTTPException(status_code=403, detail="仅接手人可以确认交接")

    case_id = handover["case_id"]
    outgoing_id = handover["outgoing_analyst_id"]
    incoming_id = handover["incoming_analyst_id"]

    # 事务内完成权限切换：接手人升为负责人，原负责人降为只读。
    conn.execute(
        "UPDATE case_members SET role = 'owner' "
        "WHERE case_id = ? AND analyst_id = ?",
        (case_id, incoming_id),
    )
    conn.execute(
        "UPDATE case_members SET role = 'readonly' "
        "WHERE case_id = ? AND analyst_id = ?",
        (case_id, outgoing_id),
    )
    conn.execute("UPDATE cases SET owner_id = ? WHERE id = ?", (incoming_id, case_id))
    conn.execute(
        "UPDATE handovers SET status = 'confirmed', confirmed_at = datetime('now') "
        "WHERE id = ?",
        (handover_id,),
    )
    confirmed = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    # 刷新权限说明以反映确认后的新角色；手写备注表不参与、不受影响。
    rebuild_handover_entries(conn, confirmed)
    return conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()


def append_note(
    conn: sqlite3.Connection,
    handover_id: int,
    analyst_id: int,
    content: str,
) -> sqlite3.Row:
    content = content.strip()
    if not content:
        raise HTTPException(status_code=422, detail="备注内容不能为空")
    handover = conn.execute(
        "SELECT * FROM handovers WHERE id = ?", (handover_id,)
    ).fetchone()
    if handover is None:
        raise HTTPException(status_code=404, detail="交接单不存在")
    # 备注是案件成员的权限；只读成员（含待确认的接手人）也可以追加。
    require_case_access(conn, handover["case_id"], analyst_id)
    if handover["status"] == "confirmed":
        raise HTTPException(status_code=409, detail="交接已确认，备注被冻结")
    cur = conn.execute(
        "INSERT INTO handover_notes (handover_id, analyst_id, content) "
        "VALUES (?, ?, ?)",
        (handover_id, analyst_id, content),
    )
    return conn.execute(
        "SELECT * FROM handover_notes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
