from __future__ import annotations

from typing import Any


def make_event(
    *,
    source_key: str = "sso",
    source_name: str = "企业 SSO",
    reliability: float = 0.95,
    source_event_id: str = "sso-1001",
    actor: str = "alice@example.com",
    occurred_at: str = "2026-11-28T09:14:22+08:00",
    timezone_name: str = "Asia/Shanghai",
    fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "source_key": source_key,
        "source_name": source_name,
        "source_reliability": reliability,
        "source_event_id": source_event_id,
        "event_type": "login",
        "actor": actor,
        "occurred_at": occurred_at,
        "timezone": timezone_name,
        "fields": fields
        if fields is not None
        else {
            "ip": "203.0.113.24",
            "device": "MacBook Pro",
            "location": "上海",
            "auth_method": "password+mfa",
        },
    }
