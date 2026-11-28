from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=8))
INCIDENT_ID = "INC-2026-1128-07"
START = datetime(2026, 11, 28, 10, 0, 0, tzinfo=TZ)


def _at(seconds: float) -> int:
    return int((START + timedelta(seconds=seconds)).timestamp() * 1000)


def seed_demo_data(connection: sqlite3.Connection) -> None:
    exists = connection.execute(
        "SELECT 1 FROM incidents WHERE id = ?",
        (INCIDENT_ID,),
    ).fetchone()
    if exists:
        return

    now_ms = _at(660)
    connection.execute(
        """
        INSERT INTO incidents
            (id, title, summary, severity, timezone, started_at_ms, created_at_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            INCIDENT_ID,
            "边界网关凭据滥用与横向移动",
            (
                "三条主机日志的时钟相差数十秒；统一校准后可还原凭据复用、"
                "反向隧道建立与批量数据读取的攻击顺序。"
            ),
            "critical",
            "Asia/Shanghai",
            _at(0),
            now_ms,
        ),
    )

    hosts = [
        ("web-01", "web-01", "10.20.8.21", "应用服务器", "#4cc9f0"),
        ("db-02", "db-02", "10.20.8.34", "数据库", "#f4a261"),
        ("edge-gw", "edge-gw", "10.20.1.1", "边界网关", "#ef476f"),
    ]
    for host_id, name, ip, role, color in hosts:
        connection.execute(
            """
            INSERT INTO hosts
                (id, incident_id, name, ip, role, color, created_at_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (host_id, INCIDENT_ID, name, ip, role, color, now_ms),
        )

    samples = {
        "web-01": (
            [320, 600, 900, 1200, 1500, 1800, 2100, 2400],
            19_120,
            [90, -160, 210, -75, 130, -220, 40, 170],
        ),
        "db-02": (
            [300, 590, 880, 1180, 1480, 1780, 2080, 2380],
            -31_260,
            [-210, 80, 260, -60, -150, 190, -20, 110],
        ),
        "edge-gw": (
            [310, 370, 430, 475],
            -44_050,
            [180, -110, 70, -220],
        ),
    }
    for host_id, (references, offset, jitters) in samples.items():
        for reference_seconds, jitter in zip(references, jitters):
            reference_ms = _at(reference_seconds)
            actual_offset = offset + jitter
            connection.execute(
                """
                INSERT INTO clock_samples
                    (host_id, raw_at_ms, reference_at_ms, source, created_at_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    host_id,
                    reference_ms - actual_offset,
                    reference_ms,
                    "NTP 对照 / SIEM 关联",
                    now_ms,
                ),
            )

    edge_segments = (
        ([505, 530, 550, 565], 7_620, [150, -90, 240, -30]),
        ([576, 592, 608, 620], -12_180, [200, -130, 60, -180]),
    )
    for references, offset, jitters in edge_segments:
        for reference_seconds, jitter in zip(references, jitters):
            reference_ms = _at(reference_seconds)
            connection.execute(
                """
                INSERT INTO clock_samples
                    (host_id, raw_at_ms, reference_at_ms, source, created_at_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "edge-gw",
                    reference_ms - (offset + jitter),
                    reference_ms,
                    "NTP 对照 / 流量镜像",
                    now_ms,
                ),
            )

    events = [
        (
            "db-02",
            451.2,
            0,
            "12 次数据库登录失败",
            "来源 10.20.8.17，目标账号 app_ro",
            "warning",
            "auth",
        ),
        (
            "db-02",
            462.85,
            0,
            "svc_report 登录成功",
            "非工作时段登录，来源与失败事件一致",
            "warning",
            "auth",
        ),
        (
            "web-01",
            489.12,
            0,
            "发现复用凭据 SSH 登录",
            "凭据指纹与 db-02 登录事件匹配",
            "critical",
            "auth",
        ),
        (
            "edge-gw",
            498.64,
            0,
            "外部 IP 首次访问管理口",
            "198.51.100.42 访问 /admin",
            "warning",
            "network",
        ),
        (
            "edge-gw",
            504.9,
            0,
            "管理口认证成功",
            "使用受信任运维账号，来源为外部 IP",
            "critical",
            "auth",
        ),
        (
            "edge-gw",
            511.4,
            1,
            "建立反向 SSH 隧道",
            "目标端口 2222，连接持续 17 分钟",
            "critical",
            "network",
        ),
        (
            "web-01",
            527.05,
            0,
            "上传异常脚本",
            "写入 /tmp/.cache/collect.sh",
            "warning",
            "file",
        ),
        (
            "db-02",
            543.3,
            0,
            "批量读取 customer_profile",
            "涉及 184,230 行客户资料",
            "critical",
            "data",
        ),
        (
            "edge-gw",
            558.72,
            1,
            "管理口会话关闭",
            "外部 IP 断开管理会话",
            "info",
            "network",
        ),
        (
            "edge-gw",
            583.45,
            2,
            "向未知地址传输 2.8 GB",
            "目的地 203.0.113.9，持续 4 分钟",
            "critical",
            "network",
        ),
        (
            "db-02",
            592.6,
            0,
            "审计日志写入",
            "数据库审计服务记录导出操作",
            "info",
            "data",
        ),
        (
            "web-01",
            605.8,
            0,
            "横向扫描 10.20.8.0/24",
            "发现 37 个开放 22 端口的主机",
            "critical",
            "network",
        ),
    ]
    host_offsets = {"web-01": 19_120, "db-02": -31_260}
    for (
        host_id,
        true_seconds,
        segment_hint,
        title,
        detail,
        severity,
        category,
    ) in events:
        if host_id == "web-01" or host_id == "db-02":
            segment = 0
            offset = host_offsets[host_id]
        else:
            segment = segment_hint
            offset = (-44_050, 7_620, -12_180)[segment]
        true_ms = _at(true_seconds)
        connection.execute(
            """
            INSERT INTO events
                (incident_id, host_id, raw_at_ms, title, detail, severity,
                 category, clock_segment, created_at_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                INCIDENT_ID,
                host_id,
                true_ms - offset,
                title,
                detail,
                severity,
                category,
                segment,
                now_ms,
            ),
        )
