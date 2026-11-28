"""应用服务：加载规则 -> 引擎脱敏 -> 预览/落库。"""

from __future__ import annotations

import sqlite3

from app.redaction.engine import RedactionEngine
from app.redaction.rules import ExportRule
from app import repositories


def build_engine(connection: sqlite3.Connection) -> RedactionEngine:
    return RedactionEngine(repositories.list_rules(connection))


def preview_incident(
    connection: sqlite3.Connection, incident_id: str
) -> dict | None:
    """生成脱敏预览，不写库。"""

    payload = repositories.get_incident_payload(connection, incident_id)
    if payload is None:
        return None
    engine = build_engine(connection)
    result = engine.redact(payload)
    return {
        "incident_id": incident_id,
        "redacted_payload": result.redacted,
        "report": result.to_report(),
    }


def export_incident(
    connection: sqlite3.Connection, incident_id: str
) -> dict | None:
    """执行“导出前脱敏”，落库并返回完整导出记录。"""

    preview = preview_incident(connection, incident_id)
    if preview is None:
        return None
    saved = repositories.save_export(
        connection,
        incident_id=incident_id,
        redacted_payload=preview["redacted_payload"],
        report=preview["report"],
    )
    record = repositories.get_export(connection, saved["export_id"])
    return record


def rule_to_out(rule: ExportRule) -> dict:
    return rule.to_dict()
