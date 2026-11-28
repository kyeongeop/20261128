"""Fixture seed loading with repository-relative path resolution."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import database


def _resolve(base_dir: Path, raw: str) -> str:
    path = Path(raw)
    if path.is_absolute():
        return str(path)
    return str((base_dir / path).resolve())


def seed_from_file(db_path: Path, seed_path: Path) -> None:
    """Seed the DB, resolving ``${FIXTURES_ROOT}`` against the seed's folder."""
    database.init_db(db_path)
    seed_path = seed_path.resolve()
    base_dir = seed_path.parent
    payload: dict[str, Any] = json.loads(seed_path.read_text(encoding="utf-8"))

    with database.connect(db_path) as connection:
        for incident in payload.get("incidents", []):
            connection.execute(
                "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?, ?)",
                (
                    incident["id"],
                    incident["title"],
                    incident.get("description", ""),
                    incident["occurred_at"],
                ),
            )
        for event in payload.get("timeline_events", []):
            connection.execute(
                "INSERT INTO timeline_events "
                "(incident_id, sequence, event_time, actor, action, detail) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event["incident_id"],
                    event["sequence"],
                    event["event_time"],
                    event.get("actor", ""),
                    event["action"],
                    event.get("detail", ""),
                ),
            )
        source_ids: dict[str, int] = {}
        for source in payload.get("evidence_sources", []):
            cursor = connection.execute(
                "INSERT INTO evidence_sources "
                "(incident_id, name, source_type, location, collected_at, config_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    source["incident_id"],
                    source["name"],
                    source["source_type"],
                    source["location"],
                    source["collected_at"],
                    json.dumps(source.get("config", {}), sort_keys=True),
                ),
            )
            source_ids[source["name"]] = cursor.lastrowid
        for item in payload.get("evidence_files", []):
            absolute = _resolve(base_dir, item["path"])
            size = Path(absolute).stat().st_size
            connection.execute(
                "INSERT INTO evidence_files "
                "(incident_id, source_id, relative_path, absolute_path, "
                "media_type, bytes_size) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    item["incident_id"],
                    source_ids.get(item.get("source_name", "")),
                    item["relative_path"],
                    absolute,
                    item.get("media_type", "application/octet-stream"),
                    size,
                ),
            )
        for exporter in payload.get("exporters", []):
            connection.execute(
                "INSERT OR REPLACE INTO exporters VALUES (?, ?, ?, ?)",
                (
                    exporter["id"],
                    exporter["name"],
                    exporter.get("team", ""),
                    exporter.get("email", ""),
                ),
            )
