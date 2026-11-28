"""Default fix-deadline policy seeded into a fresh database.

The last rule is a fully wildcard safety net at seven days, preserving the
historical uniform behaviour for anything that does not match a stricter
rule. Columns that are NULL act as wildcards.
"""

from __future__ import annotations

import sqlite3

from .timeutil import utcnow_iso

DEFAULT_RULES: tuple[dict, ...] = (
    {
        "name": "critical-internet-high",
        "description": "互联网可达且承载高等级数据的资产",
        "reachability": "internet",
        "asset_exposure": "public",
        "data_level": "high",
        "days": 7,
        "priority": 10,
    },
    {
        "name": "internet-high",
        "description": "互联网可达资产上的高等级数据",
        "reachability": "internet",
        "asset_exposure": None,
        "data_level": "high",
        "days": 10,
        "priority": 20,
    },
    {
        "name": "public-medium",
        "description": "公网暴露资产上的中等级数据",
        "reachability": None,
        "asset_exposure": "public",
        "data_level": "medium",
        "days": 15,
        "priority": 30,
    },
    {
        "name": "internet-any",
        "description": "所有互联网可达资产",
        "reachability": "internet",
        "asset_exposure": None,
        "data_level": None,
        "days": 20,
        "priority": 40,
    },
    {
        "name": "internal-sensitive",
        "description": "内部可达资产上的高/中等级数据",
        "reachability": "internal",
        "asset_exposure": None,
        "data_level": None,
        "days": 30,
        "priority": 50,
    },
    {
        "name": "isolated",
        "description": "隔离网络中的资产",
        "reachability": "isolated",
        "asset_exposure": None,
        "data_level": None,
        "days": 45,
        "priority": 60,
    },
    {
        "name": "low-data",
        "description": "低等级数据资产",
        "reachability": None,
        "asset_exposure": None,
        "data_level": "low",
        "days": 60,
        "priority": 70,
    },
    {
        "name": "default-seven-days",
        "description": "兜底规则：统一七天期限",
        "reachability": None,
        "asset_exposure": None,
        "data_level": None,
        "days": 7,
        "priority": 1000,
    },
)


def seed_default_policy(conn: sqlite3.Connection) -> None:
    """Insert meta row and default rules only on first initialization."""
    row = conn.execute("SELECT id FROM policy_meta WHERE id = 1").fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO policy_meta (id, policy_version, updated_at) "
            "VALUES (1, 1, ?)",
            (utcnow_iso(),),
        )

    existing = conn.execute("SELECT COUNT(*) AS n FROM deadline_rules").fetchone()
    if existing["n"] > 0:
        return

    now = utcnow_iso()
    conn.executemany(
        """
        INSERT INTO deadline_rules (
            name, description, reachability, asset_exposure, data_level,
            days, priority, active, version, created_at, updated_at
        ) VALUES (
            :name, :description, :reachability, :asset_exposure, :data_level,
            :days, :priority, 1, 1, :now, :now
        )
        """,
        [{**rule, "now": now} for rule in DEFAULT_RULES],
    )
