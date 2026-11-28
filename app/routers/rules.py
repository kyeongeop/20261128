"""导出脱敏规则管理接口。"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app import repositories
from app.dependencies import get_connection
from app.redaction.rules import ContextException, ExportRule, RuleType
from app.schemas import RuleIn, RuleOut

router = APIRouter(prefix="/rules", tags=["rules"])


def _to_rule(body: RuleIn) -> ExportRule:
    return ExportRule(
        id=body.id,
        name=body.name,
        rule_type=RuleType(body.rule_type),
        pattern=body.pattern,
        replacement_label=body.replacement_label,
        enabled=body.enabled,
        priority=body.priority,
        exceptions=tuple(
            ContextException(
                path_glob=item.path_glob,
                equals=item.equals,
                value_regex=item.value_regex,
                reason=item.reason,
            )
            for item in body.exceptions
        ),
    )


@router.get("", response_model=list[RuleOut])
def list_rules(
    connection: sqlite3.Connection = Depends(get_connection),
) -> list[dict]:
    return [rule.to_dict() for rule in repositories.list_rules(connection)]


@router.put("/{rule_id}", response_model=RuleOut)
def upsert_rule(
    rule_id: str,
    body: RuleIn,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    if body.id != rule_id:
        raise HTTPException(status_code=400, detail="路径与请求体规则 id 不一致")
    rule = _to_rule(body)
    repositories.upsert_rule(connection, rule)
    return repositories.get_rule(connection, rule_id).to_dict()


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: RuleIn,
    connection: sqlite3.Connection = Depends(get_connection),
) -> dict:
    if repositories.get_rule(connection, body.id) is not None:
        raise HTTPException(status_code=409, detail="规则 id 已存在")
    rule = _to_rule(body)
    repositories.upsert_rule(connection, rule)
    return repositories.get_rule(connection, body.id).to_dict()


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str,
    connection: sqlite3.Connection = Depends(get_connection),
) -> Response:
    if repositories.get_rule(connection, rule_id) is None:
        raise HTTPException(status_code=404, detail="规则不存在")
    connection.execute("DELETE FROM export_rules WHERE id = ?", (rule_id,))
    connection.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
