from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from app.timeutil import parse_timestamp


EVENT_LABELS = {
    "login": "登录",
    "logout": "登出",
    "mfa": "多因素认证",
    "password_reset": "密码重置",
}

TIME_FIELD_NAMES = {
    "occurred_at",
    "occurred_at_utc",
    "timestamp",
    "time",
    "event_time",
    "event_id",
    "source_event_id",
}


def event_label(event_type: str) -> str:
    return EVENT_LABELS.get(event_type, event_type)


def confidence_label(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.6:
        return "medium"
    return "low"


def _display_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _comparable_value(value: Any) -> str:
    if isinstance(value, str):
        return value.strip().casefold()
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True).casefold()
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _diff(
    field: str,
    label: str,
    kind: str,
    records: list[dict[str, Any]],
    getter,
    *,
    affects_confidence: bool,
) -> dict[str, Any]:
    values = []
    comparable = []
    for record in records:
        raw_value = getter(record)
        values.append(
            {
                "raw_event_id": record["id"],
                "source_key": record["source_key"],
                "source_name": record["source_name"],
                "value": _display_value(raw_value),
            }
        )
        comparable.append(_comparable_value(raw_value))
    return {
        "field": field,
        "label": label,
        "kind": kind,
        "values": values,
        "same": len(set(comparable)) == 1,
        "affects_confidence": affects_confidence,
    }


def build_field_diffs(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    diffs = [
        _diff(
            "source",
            "来源系统",
            "system",
            records,
            lambda item: item["source_name"],
            affects_confidence=False,
        ),
        _diff(
            "source_event_id",
            "来源事件 ID",
            "system",
            records,
            lambda item: item["source_event_id"],
            affects_confidence=False,
        ),
        _diff(
            "occurred_at",
            "来源时间（原文）",
            "time",
            records,
            lambda item: item["occurred_at"],
            affects_confidence=False,
        ),
        _diff(
            "occurred_at_utc",
            "来源时间（UTC）",
            "time",
            records,
            lambda item: item["occurred_at_utc"],
            affects_confidence=False,
        ),
        _diff(
            "timezone",
            "来源时区",
            "time",
            records,
            lambda item: item.get("timezone"),
            affects_confidence=False,
        ),
    ]

    field_names = sorted(
        {
            key
            for record in records
            for key in record["fields"].keys()
            if key not in TIME_FIELD_NAMES
        }
    )
    for field in field_names:
        diffs.append(
            _diff(
                field,
                field,
                "payload",
                records,
                lambda item, key=field: item["fields"].get(key),
                affects_confidence=True,
            )
        )
    return diffs


def analyse_candidate(
    records: list[dict[str, Any]], window_seconds: int
) -> dict[str, Any]:
    timestamps = [parse_timestamp(record["occurred_at_utc"]) for record in records]
    delta_seconds = max(
        abs((left - right).total_seconds())
        for left in timestamps
        for right in timestamps
    )

    time_agreement = max(0.0, 1.0 - (delta_seconds / window_seconds))
    field_diffs = build_field_diffs(records)
    comparable = [item for item in field_diffs if item["affects_confidence"]]
    field_agreement = (
        sum(1 for item in comparable if item["same"]) / len(comparable)
        if comparable
        else 0.5
    )
    source_reliability = sum(
        float(record["source_reliability"]) for record in records
    ) / len(records)

    weights = {
        "time_agreement": 0.5,
        "field_agreement": 0.3,
        "source_reliability": 0.2,
    }
    score = round(
        time_agreement * weights["time_agreement"]
        + field_agreement * weights["field_agreement"]
        + source_reliability * weights["source_reliability"],
        3,
    )
    differences = sum(1 for item in comparable if not item["same"])
    return {
        "confidence": score,
        "confidence_label": confidence_label(score),
        "time_delta_seconds": round(delta_seconds, 3),
        "field_diffs": field_diffs,
        "confidence_factors": {
            "time_agreement": round(time_agreement, 3),
            "field_agreement": round(field_agreement, 3),
            "source_reliability": round(source_reliability, 3),
            "comparable_field_count": len(comparable),
            "different_field_count": differences,
            "weights": weights,
        },
    }
