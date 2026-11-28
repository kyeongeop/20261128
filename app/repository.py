from __future__ import annotations

import sqlite3
import time
from datetime import UTC, datetime
from typing import Any, Literal

from app.clock import (
    ClockEstimate,
    ClockSample,
    ClockSegment,
    apply_manual_delta,
    estimate_clock,
)

ViewName = Literal["raw", "corrected"]


class NotFoundError(LookupError):
    pass


def _iso(ms: int | None) -> str | None:
    if ms is None:
        return None
    value = datetime.fromtimestamp(ms / 1000, tz=UTC)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def list_incidents(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = connection.execute(
        """
        SELECT i.*,
               COUNT(DISTINCT e.host_id) AS host_count,
               COUNT(e.id) AS event_count
        FROM incidents i
        LEFT JOIN events e ON e.incident_id = i.id
        GROUP BY i.id
        ORDER BY i.started_at_ms DESC
        """
    ).fetchall()
    return [
        {
            "id": row["id"],
            "title": row["title"],
            "summary": row["summary"],
            "severity": row["severity"],
            "timezone": row["timezone"],
            "started_at_ms": row["started_at_ms"],
            "started_at": _iso(row["started_at_ms"]),
            "host_count": row["host_count"],
            "event_count": row["event_count"],
        }
        for row in rows
    ]


def build_timeline(
    connection: sqlite3.Connection,
    incident_id: str,
    view: ViewName = "corrected",
) -> dict[str, Any]:
    if view not in ("raw", "corrected"):
        raise ValueError("view must be 'raw' or 'corrected'")

    incident = connection.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()
    if incident is None:
        raise NotFoundError(f"Incident {incident_id} not found")

    host_rows = connection.execute(
        "SELECT * FROM hosts WHERE incident_id = ? ORDER BY name",
        (incident_id,),
    ).fetchall()
    hosts: dict[str, dict[str, Any]] = {}
    observed_breaks: list[dict[str, Any]] = []
    for row in host_rows:
        samples = _load_samples(connection, row["id"])
        estimate = estimate_clock(samples, row["jump_threshold_ms"])
        delta_ms = 0
        if row["manual_offset_ms"] is not None:
            delta_ms = row["manual_offset_ms"] - estimate.latest_segment.offset_ms
        confidence_ms = row["manual_confidence_ms"]
        effective: list[ClockSegment] = []
        for segment in estimate.segments:
            if confidence_ms is None:
                effective.append(segment)
            else:
                effective.append(apply_manual_delta(segment, delta_ms, confidence_ms))

        host_payload = _host_payload(row, estimate, effective, delta_ms)
        hosts[row["id"]] = host_payload
        for jump in estimate.jumps:
            before = effective[jump.index - 1]
            after = effective[jump.index]
            observed_breaks.append(
                {
                    "id": f"{row['id']}:clock-jump:{jump.index}",
                    "type": "clock_jump",
                    "host_id": row["id"],
                    "host_name": row["name"],
                    "host_color": row["color"],
                    "at_ms": jump.at_ms,
                    "at": _iso(jump.at_ms),
                    "raw_at_ms": jump.raw_at_ms,
                    "raw_at": _iso(jump.raw_at_ms),
                    "delta_ms": jump.delta_ms,
                    "from_offset_ms": before.offset_ms,
                    "to_offset_ms": after.offset_ms,
                    "confidence_before": _offset_confidence(before),
                    "confidence_after": _offset_confidence(after),
                }
            )

    event_rows = connection.execute(
        """
        SELECT e.*, h.name AS host_name, h.role AS host_role, h.color AS host_color
        FROM events e
        JOIN hosts h ON h.id = e.host_id
        WHERE e.incident_id = ?
        ORDER BY e.id
        """,
        (incident_id,),
    ).fetchall()
    events = [_event_payload(row, hosts[row["host_id"]]) for row in event_rows]
    for host in hosts.values():
        host.pop("_effective", None)
    _assign_positions(events)

    break_items = []
    for item in observed_breaks:
        break_items.append(
            {
                **item,
                "item_type": "clock_jump",
                "display_at_ms": item["raw_at_ms"] if view == "raw" else item["at_ms"],
                "raw_position": None,
                "corrected_position": None,
            }
        )

    if view == "raw":
        ordered_events = sorted(
            events, key=lambda item: (item["raw_at_ms"], item["id"])
        )
        for item in break_items:
            item["display_at_ms"] = item["raw_at_ms"]
    else:
        ordered_events = sorted(
            events,
            key=lambda item: (item["corrected_at_ms"], item["raw_at_ms"], item["id"]),
        )
        for item in break_items:
            item["display_at_ms"] = item["at_ms"]

    event_items = []
    for item in ordered_events:
        event_item = dict(item, item_type="event")
        event_item["display_at_ms"] = (
            item["raw_at_ms"] if view == "raw" else item["corrected_at_ms"]
        )
        event_items.append(event_item)
    items = event_items
    items.extend(break_items)
    items.sort(
        key=lambda item: (
            item["display_at_ms"],
            item["item_type"] != "event",
            item["id"],
        )
    )
    for item in items:
        item["display_at"] = _iso(item["display_at_ms"])

    reordered_count = sum(
        1 for event in events if event["raw_position"] != event["corrected_position"]
    )
    summary = {
        "host_count": len(hosts),
        "event_count": len(events),
        "jump_count": len(break_items),
        "sample_count": sum(host["sample_count"] for host in hosts.values()),
        "reordered_count": reordered_count,
        "order_changed": reordered_count > 0,
    }
    return {
        "incident": {
            "id": incident["id"],
            "title": incident["title"],
            "summary": incident["summary"],
            "severity": incident["severity"],
            "timezone": incident["timezone"],
            "started_at_ms": incident["started_at_ms"],
            "started_at": _iso(incident["started_at_ms"]),
        },
        "view": view,
        "summary": summary,
        "hosts": list(hosts.values()),
        "events": events,
        "breaks": break_items,
        "items": items,
    }


def _load_samples(connection: sqlite3.Connection, host_id: str) -> list[ClockSample]:
    rows = connection.execute(
        """
        SELECT id, raw_at_ms, reference_at_ms, source
        FROM clock_samples
        WHERE host_id = ?
        ORDER BY reference_at_ms, id
        """,
        (host_id,),
    ).fetchall()
    return [ClockSample(**dict(row)) for row in rows]


def _host_payload(
    row: sqlite3.Row,
    estimate: ClockEstimate,
    effective: list[ClockSegment],
    delta_ms: int,
) -> dict[str, Any]:
    latest_auto = estimate.latest_segment
    latest = effective[-1]
    manual = row["manual_offset_ms"] is not None
    segment_payloads = []
    for segment in effective:
        auto = estimate.segments[segment.index]
        segment_payloads.append(
            {
                "index": segment.index,
                "offset_ms": segment.offset_ms,
                "auto_offset_ms": auto.offset_ms,
                "confidence": _offset_confidence(segment),
                "auto_confidence": _offset_confidence(auto),
                "sample_count": segment.sample_count,
                "raw_from": _iso(segment.raw_from_ms),
                "raw_to": _iso(segment.raw_to_ms),
                "reference_from": _iso(segment.reference_from_ms),
                "reference_to": _iso(segment.reference_to_ms),
            }
        )
    return {
        "id": row["id"],
        "name": row["name"],
        "ip": row["ip"],
        "role": row["role"],
        "color": row["color"],
        "jump_threshold_ms": row["jump_threshold_ms"],
        "sample_count": estimate.sample_count,
        "jump_count": len(estimate.jumps),
        "auto_offset_ms": latest_auto.offset_ms,
        "offset_ms": latest.offset_ms,
        "confidence": _offset_confidence(latest),
        "auto_confidence": _offset_confidence(latest_auto),
        "manual_delta_ms": delta_ms if manual else 0,
        "segments": segment_payloads,
        "correction": {
            "active": manual,
            "source": "manual" if manual else "auto",
            "offset_ms": row["manual_offset_ms"],
            "confidence_ms": row["manual_confidence_ms"],
            "note": row["manual_note"] or "",
            "updated_at_ms": row["manual_updated_at_ms"],
            "updated_at": _iso(row["manual_updated_at_ms"]),
        },
        "_effective": effective,
    }


def _offset_confidence(segment: ClockSegment) -> dict[str, Any]:
    return {
        "level": 0.95,
        "low_ms": segment.confidence_low_ms,
        "high_ms": segment.confidence_high_ms,
    }


def _event_payload(row: sqlite3.Row, host: dict[str, Any]) -> dict[str, Any]:
    segments: list[ClockSegment] = host["_effective"]
    segment_index = max(0, min(row["clock_segment"], len(segments) - 1))
    segment = segments[segment_index]
    corrected_at_ms = row["raw_at_ms"] + segment.offset_ms
    return {
        "id": row["id"],
        "item_type": "event",
        "host_id": row["host_id"],
        "host_name": row["host_name"],
        "host_role": row["host_role"],
        "host_color": row["host_color"],
        "title": row["title"],
        "detail": row["detail"],
        "severity": row["severity"],
        "category": row["category"],
        "clock_segment": segment_index,
        "offset_ms": segment.offset_ms,
        "raw_at_ms": row["raw_at_ms"],
        "raw_at": _iso(row["raw_at_ms"]),
        "corrected_at_ms": corrected_at_ms,
        "corrected_at": _iso(corrected_at_ms),
        "corrected_confidence": {
            "level": 0.95,
            "low_ms": row["raw_at_ms"] + segment.confidence_low_ms,
            "high_ms": row["raw_at_ms"] + segment.confidence_high_ms,
        },
        "raw_position": None,
        "corrected_position": None,
        "order_changed": False,
    }


def _assign_positions(events: list[dict[str, Any]]) -> None:
    raw_order = sorted(events, key=lambda item: (item["raw_at_ms"], item["id"]))
    corrected_order = sorted(
        events,
        key=lambda item: (item["corrected_at_ms"], item["raw_at_ms"], item["id"]),
    )
    for position, event in enumerate(raw_order, start=1):
        event["raw_position"] = position
    for position, event in enumerate(corrected_order, start=1):
        event["corrected_position"] = position
    for event in events:
        event["order_changed"] = event["raw_position"] != event["corrected_position"]


def set_host_correction(
    connection: sqlite3.Connection,
    host_id: str,
    *,
    offset_ms: int,
    confidence_ms: int,
    note: str,
) -> str:
    row = connection.execute(
        "SELECT incident_id FROM hosts WHERE id = ?",
        (host_id,),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Host {host_id} not found")
    connection.execute(
        """
        UPDATE hosts
        SET manual_offset_ms = ?,
            manual_confidence_ms = ?,
            manual_note = ?,
            manual_updated_at_ms = ?
        WHERE id = ?
        """,
        (offset_ms, confidence_ms, note.strip(), int(time.time() * 1000), host_id),
    )
    return row["incident_id"]


def clear_host_correction(
    connection: sqlite3.Connection,
    host_id: str,
) -> str:
    row = connection.execute(
        "SELECT incident_id FROM hosts WHERE id = ?",
        (host_id,),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Host {host_id} not found")
    connection.execute(
        """
        UPDATE hosts
        SET manual_offset_ms = NULL,
            manual_confidence_ms = NULL,
            manual_note = NULL,
            manual_updated_at_ms = NULL
        WHERE id = ?
        """,
        (host_id,),
    )
    return row["incident_id"]
