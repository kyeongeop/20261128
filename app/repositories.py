"""数据库仓库：规则、事件与导出记录。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from app.redaction.rules import ContextException, ExportRule, RuleType


def canonical_json(value: object) -> str:
    """确定性 JSON 序列化：固定分隔符与键顺序，保证哈希可复现。"""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def content_hash(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


# ------------------------------------------------------------ 规则
def _row_to_rule(row: sqlite3.Row) -> ExportRule:
    exceptions = tuple(
        ContextException.from_dict(item)
        for item in json.loads(row["exceptions_json"])
    )
    return ExportRule(
        id=row["id"],
        name=row["name"],
        rule_type=RuleType(row["rule_type"]),
        pattern=row["pattern"],
        replacement_label=row["replacement_label"],
        enabled=bool(row["enabled"]),
        priority=row["priority"],
        exceptions=exceptions,
    )


def list_rules(connection: sqlite3.Connection) -> list[ExportRule]:
    rows = connection.execute(
        "SELECT * FROM export_rules ORDER BY priority, id"
    ).fetchall()
    return [_row_to_rule(row) for row in rows]


def get_rule(connection: sqlite3.Connection, rule_id: str) -> ExportRule | None:
    row = connection.execute(
        "SELECT * FROM export_rules WHERE id = ?", (rule_id,)
    ).fetchone()
    return _row_to_rule(row) if row else None


def upsert_rule(connection: sqlite3.Connection, rule: ExportRule) -> None:
    exceptions_json = json.dumps(
        [
            {
                "path_glob": item.path_glob,
                "equals": item.equals,
                "value_regex": item.value_regex,
                "reason": item.reason,
            }
            for item in rule.exceptions
        ],
        ensure_ascii=False,
    )
    connection.execute(
        """
        INSERT INTO export_rules
            (id, name, rule_type, pattern, replacement_label,
             enabled, priority, exceptions_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name=excluded.name,
            rule_type=excluded.rule_type,
            pattern=excluded.pattern,
            replacement_label=excluded.replacement_label,
            enabled=excluded.enabled,
            priority=excluded.priority,
            exceptions_json=excluded.exceptions_json
        """,
        (
            rule.id,
            rule.name,
            rule.rule_type.value,
            rule.pattern,
            rule.replacement_label,
            int(rule.enabled),
            rule.priority,
            exceptions_json,
        ),
    )
    connection.commit()


def seed_default_rules(
    connection: sqlite3.Connection, fixture_path: Path
) -> int:
    """从仓库 fixture 写入默认规则；已存在的 id 不覆盖。"""

    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    inserted = 0
    for item in data:
        if get_rule(connection, item["id"]) is not None:
            continue
        upsert_rule(connection, ExportRule.from_dict(item))
        inserted += 1
    return inserted


# ------------------------------------------------------------ 事件
def upsert_incident(
    connection: sqlite3.Connection,
    incident_id: str,
    title: str,
    severity: str,
    payload: dict,
) -> None:
    connection.execute(
        """
        INSERT INTO incidents (incident_id, title, severity, payload)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(incident_id) DO UPDATE SET
            title=excluded.title,
            severity=excluded.severity,
            payload=excluded.payload
        """,
        (incident_id, title, severity, canonical_json(payload)),
    )
    connection.commit()


def get_incident_payload(
    connection: sqlite3.Connection, incident_id: str
) -> dict | None:
    row = connection.execute(
        "SELECT payload FROM incidents WHERE incident_id = ?", (incident_id,)
    ).fetchone()
    return json.loads(row["payload"]) if row else None


def list_incidents(connection: sqlite3.Connection) -> list[dict]:
    rows = connection.execute(
        "SELECT incident_id, title, severity, created_at "
        "FROM incidents ORDER BY incident_id"
    ).fetchall()
    return [dict(row) for row in rows]


# ------------------------------------------------------------ 导出
def save_export(
    connection: sqlite3.Connection,
    incident_id: str,
    redacted_payload: object,
    report: dict,
) -> dict:
    payload_text = canonical_json(redacted_payload)
    digest = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
    cursor = connection.execute(
        """
        INSERT INTO exports
            (incident_id, redacted_payload, report_json, content_hash)
        VALUES (?, ?, ?, ?)
        """,
        (incident_id, payload_text, canonical_json(report), digest),
    )
    connection.commit()
    return {
        "export_id": cursor.lastrowid,
        "incident_id": incident_id,
        "content_hash": digest,
    }


def list_exports(connection: sqlite3.Connection, incident_id: str) -> list[dict]:
    rows = connection.execute(
        "SELECT export_id, incident_id, content_hash, created_at "
        "FROM exports WHERE incident_id = ? ORDER BY export_id",
        (incident_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_export(
    connection: sqlite3.Connection, export_id: int
) -> dict | None:
    row = connection.execute(
        "SELECT * FROM exports WHERE export_id = ?", (export_id,)
    ).fetchone()
    if row is None:
        return None
    return {
        "export_id": row["export_id"],
        "incident_id": row["incident_id"],
        "redacted_payload": json.loads(row["redacted_payload"]),
        "report": json.loads(row["report_json"]),
        "content_hash": row["content_hash"],
        "created_at": row["created_at"],
    }
