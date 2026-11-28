"""Rule management endpoints."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from ..db import get_db
from ..policy import service
from ..schemas import RuleCreate, RuleOut, RuleUpdate

router = APIRouter(prefix="/api/rules", tags=["rules"])


def _rule_or_404(conn: sqlite3.Connection, rule_id: int) -> dict:
    rule = service.get_rule(conn, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"规则 {rule_id} 不存在")
    return rule


@router.get("", response_model=list[RuleOut])
def list_rules(
    active_only: bool = False, conn: sqlite3.Connection = Depends(get_db)
):
    return service.list_rules(conn, include_inactive=not active_only)


@router.post("", response_model=RuleOut, status_code=201)
def create_rule(payload: RuleCreate, conn: sqlite3.Connection = Depends(get_db)):
    try:
        return service.create_rule(conn, payload.model_dump())
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=f"规则名已存在：{exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{rule_id}", response_model=RuleOut)
def get_rule(rule_id: int, conn: sqlite3.Connection = Depends(get_db)):
    return _rule_or_404(conn, rule_id)


@router.patch("/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: int,
    payload: RuleUpdate,
    conn: sqlite3.Connection = Depends(get_db),
):
    _rule_or_404(conn, rule_id)
    try:
        updated = service.update_rule(
            conn, rule_id, payload.model_dump(exclude_unset=True)
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=f"规则名已存在：{exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return updated


@router.delete("/{rule_id}", status_code=204)
def delete_rule(rule_id: int, conn: sqlite3.Connection = Depends(get_db)):
    if not service.delete_rule(conn, rule_id):
        raise HTTPException(status_code=404, detail=f"规则 {rule_id} 不存在")
