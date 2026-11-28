from __future__ import annotations

from app.db import Database
from app.service import TimelineService


def _event(
    source_key: str,
    source_name: str,
    reliability: float,
    event_id: str,
    actor: str,
    occurred_at: str,
    timezone_name: str,
    **fields,
) -> dict:
    return {
        "source_key": source_key,
        "source_name": source_name,
        "source_reliability": reliability,
        "source_event_id": event_id,
        "event_type": "login",
        "actor": actor,
        "occurred_at": occurred_at,
        "timezone": timezone_name,
        "fields": fields,
    }


def seed_demo_data(service: TimelineService, database: Database) -> bool:
    with database.connect() as connection:
        existing = connection.execute(
            "SELECT COUNT(*) AS count FROM raw_events"
        ).fetchone()["count"]
    if existing:
        return False

    alice = service.ingest_event(
        _event(
            "sso",
            "企业 SSO",
            0.95,
            "sso-alice-1001",
            "alice@example.com",
            "2026-11-28T09:14:22+08:00",
            "Asia/Shanghai",
            ip="203.0.113.24",
            device="MacBook Pro",
            location="上海",
            auth_method="password+mfa",
        )
    )
    service.ingest_event(
        _event(
            "vpn",
            "VPN 网关",
            0.82,
            "vpn-alice-7781",
            "alice@example.com",
            "2026-11-28T01:15:03Z",
            "UTC",
            ip="203.0.113.24",
            device="MacBook Pro",
            location="上海",
            auth_method="password+mfa",
        )
    )

    bob = service.ingest_event(
        _event(
            "sso",
            "企业 SSO",
            0.95,
            "sso-bob-1042",
            "bob@example.com",
            "2026-11-28T10:02:00+08:00",
            "Asia/Shanghai",
            ip="198.51.100.7",
            device="Windows 11",
            location="北京",
            auth_method="password",
        )
    )
    service.ingest_event(
        _event(
            "vpn",
            "VPN 网关",
            0.82,
            "vpn-bob-7810",
            "bob@example.com",
            "2026-11-28T02:03:20Z",
            "UTC",
            ip="198.51.100.88",
            device="Windows 11",
            location="北京",
            auth_method="password+mfa",
        )
    )

    service.ingest_event(
        _event(
            "radius",
            "RADIUS 认证",
            0.88,
            "radius-carol-309",
            "carol@example.com",
            "2026-11-28T10:42:18+08:00",
            "Asia/Shanghai",
            ip="192.0.2.55",
            device="iPhone 16",
            location="深圳",
            auth_method="certificate",
        )
    )
    carol_pair = service.ingest_event(
        _event(
            "siem",
            "SIEM 审计",
            0.72,
            "siem-carol-9002",
            "carol@example.com",
            "2026-11-28T02:42:30Z",
            "UTC",
            ip="192.0.2.55",
            device="iPhone 16",
            location="深圳",
            auth_method="certificate",
        )
    )
    service.decide(
        carol_pair["candidate_id"],
        "unknown",
        "demo-analyst",
        "两系统记录接近，但缺少会话 ID，先标记未知。",
    )

    service.ingest_event(
        _event(
            "sso",
            "企业 SSO",
            0.95,
            "sso-dave-1100",
            "dave@example.com",
            "2026-11-28T11:30:00+08:00",
            "Asia/Shanghai",
            ip="203.0.113.80",
            device="ThinkPad X1",
            location="杭州",
            auth_method="password+mfa",
        )
    )
    dave_pair = service.ingest_event(
        _event(
            "vpn",
            "VPN 网关",
            0.82,
            "vpn-dave-7899",
            "dave@example.com",
            "2026-11-28T03:30:16Z",
            "UTC",
            ip="203.0.113.80",
            device="ThinkPad X1",
            location="杭州",
            auth_method="password+mfa",
        )
    )
    service.decide(
        dave_pair["candidate_id"],
        "keep",
        "demo-analyst",
        "IP、设备和认证方式一致，保留为一个合并事件。",
    )

    service.ingest_event(
        _event(
            "sso",
            "企业 SSO",
            0.95,
            "sso-erin-1200",
            "erin@example.com",
            "2026-11-28T13:10:00+08:00",
            "Asia/Shanghai",
            ip="203.0.113.140",
            device="Pixel 9",
            location="广州",
            auth_method="password",
        )
    )
    erin_pair = service.ingest_event(
        _event(
            "vpn",
            "VPN 网关",
            0.82,
            "vpn-erin-7950",
            "erin@example.com",
            "2026-11-28T05:14:30Z",
            "UTC",
            ip="198.51.100.201",
            device="Unknown",
            location="成都",
            auth_method="password",
        )
    )
    service.decide(
        erin_pair["candidate_id"],
        "split",
        "demo-analyst",
        "设备、位置和 IP 均不同，拆分为两个独立事件。",
    )

    # Keep these IDs available for debugging the demo data layout.
    _ = (alice, bob)
    return True
