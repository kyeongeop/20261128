"""Merge / split / diff business logic for the triage workbench."""
from __future__ import annotations

import difflib
import json
import sqlite3


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


def get_case(conn: sqlite3.Connection, case_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"case {case_id} not found")
    return row


def case_payload(conn: sqlite3.Connection, case_id: int) -> dict:
    case = get_case(conn, case_id)
    aliases = conn.execute(
        "SELECT alias, source FROM case_aliases WHERE case_id = ? ORDER BY alias",
        (case_id,),
    ).fetchall()
    observations = conn.execute(
        "SELECT source, description, evidence, observed_at "
        "FROM source_observations WHERE case_id = ? ORDER BY id",
        (case_id,),
    ).fetchall()
    comments = conn.execute(
        "SELECT id, author, body, created_at FROM comments "
        "WHERE case_id = ? ORDER BY id",
        (case_id,),
    ).fetchall()
    return {
        "id": case["id"],
        "title": case["title"],
        "status": case["status"],
        "assignee": case["assignee"],
        "merged_into": case["merged_into"],
        "aliases": [dict(a) for a in aliases],
        "observations": [
            {**dict(o), "evidence": json.loads(o["evidence"])} for o in observations
        ],
        "comments": [dict(c) for c in comments],
    }


def merge_preview(conn: sqlite3.Connection, case_ids: list[int]) -> dict:
    """Per-source descriptions, evidence and description diffs for a group."""
    per_case = []
    for cid in case_ids:
        payload = case_payload(conn, cid)
        per_case.append(
            {
                "case_id": cid,
                "title": payload["title"],
                "assignee": payload["assignee"],
                "aliases": payload["aliases"],
                "observations": payload["observations"],
            }
        )

    diffs = []
    base = per_case[0]
    base_desc = "\n".join(o["description"] for o in base["observations"])
    for other in per_case[1:]:
        other_desc = "\n".join(o["description"] for o in other["observations"])
        diff = difflib.unified_diff(
            base_desc.splitlines(),
            other_desc.splitlines(),
            fromfile=f"case-{base['case_id']}",
            tofile=f"case-{other['case_id']}",
            lineterm="",
        )
        diffs.append(
            {
                "from_case_id": base["case_id"],
                "to_case_id": other["case_id"],
                "unified_diff": list(diff),
            }
        )
    return {"cases": per_case, "description_diffs": diffs}


def confirm_merge(conn: sqlite3.Connection, proposal_id: int, decided_by: str) -> dict:
    proposal = conn.execute(
        "SELECT * FROM merge_proposals WHERE id = ?", (proposal_id,)
    ).fetchone()
    if proposal is None:
        raise NotFoundError(f"merge proposal {proposal_id} not found")
    if proposal["status"] != "pending":
        raise ConflictError(f"proposal already {proposal['status']}")

    primary_id = proposal["primary_case_id"]
    primary = get_case(conn, primary_id)
    if primary["status"] != "open":
        raise ConflictError("primary case is not open")

    member_ids = [
        r["case_id"]
        for r in conn.execute(
            "SELECT case_id FROM merge_proposal_members WHERE proposal_id = ?",
            (proposal_id,),
        )
    ]
    for mid in member_ids:
        member = get_case(conn, mid)
        if member["status"] != "open":
            raise ConflictError(f"case {mid} is not open")

    conn.execute(
        "UPDATE merge_proposals SET status = 'confirmed', decided_by = ?, "
        "decided_at = datetime('now') WHERE id = ?",
        (decided_by, proposal_id),
    )
    cur = conn.execute(
        "INSERT INTO merge_events (proposal_id, primary_case_id) VALUES (?, ?)",
        (proposal_id, primary_id),
    )
    event_id = cur.lastrowid

    for mid in member_ids:
        member = get_case(conn, mid)
        conn.execute(
            "INSERT INTO merge_event_members (event_id, case_id, assignee_snapshot) "
            "VALUES (?, ?, ?)",
            (event_id, mid, member["assignee"]),
        )
        conn.execute(
            "UPDATE cases SET status = 'merged', merged_into = ?, assignee = ? "
            "WHERE id = ?",
            (primary_id, primary["assignee"], mid),
        )
        conn.execute(
            "INSERT INTO assignee_history (case_id, assignee, reason) "
            "VALUES (?, ?, ?)",
            (mid, primary["assignee"], f"merged into case {primary_id}"),
        )
    conn.commit()
    return {"event_id": event_id, "primary_case_id": primary_id,
            "merged_case_ids": member_ids}


def split_merge(conn: sqlite3.Connection, primary_case_id: int, split_by: str) -> dict:
    """Split a merged case: restore each member's status, assignee and history.

    Comments were never moved off their origin case, so each restored case
    naturally keeps its own historical comments; the assignee is restored
    from the snapshot taken at merge time.
    """
    event = conn.execute(
        "SELECT * FROM merge_events WHERE primary_case_id = ? AND split_at IS NULL "
        "ORDER BY id DESC LIMIT 1",
        (primary_case_id,),
    ).fetchone()
    if event is None:
        raise NotFoundError(f"case {primary_case_id} has no active merge")

    members = conn.execute(
        "SELECT case_id, assignee_snapshot FROM merge_event_members "
        "WHERE event_id = ?",
        (event["id"],),
    ).fetchall()
    restored = []
    for member in members:
        conn.execute(
            "UPDATE cases SET status = 'open', merged_into = NULL, assignee = ? "
            "WHERE id = ?",
            (member["assignee_snapshot"], member["case_id"]),
        )
        conn.execute(
            "INSERT INTO assignee_history (case_id, assignee, reason) "
            "VALUES (?, ?, ?)",
            (member["case_id"], member["assignee_snapshot"],
             f"restored by split of case {primary_case_id}"),
        )
        restored.append(member["case_id"])

    conn.execute(
        "UPDATE merge_events SET split_at = datetime('now'), split_by = ? "
        "WHERE id = ?",
        (split_by, event["id"]),
    )
    conn.commit()
    return {"event_id": event["id"], "restored_case_ids": restored}
