"""Export query results as CSV or JSON."""

from __future__ import annotations

import csv
import io
import json

from .engine import QueryResult

COLUMNS = ["chain", "step", "id", "ts", "host", "service", "level",
           "type", "message", "trace_id", "duration_ms", "tags"]


def to_json(result: QueryResult) -> str:
    payload = {
        "query": result.query,
        "limit": result.limit,
        "matched": result.matched,
        "truncated": result.truncated,
        "chains": result.chains,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def to_csv(result: QueryResult) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(COLUMNS)
    for chain_index, chain in enumerate(result.chains, start=1):
        for step, event in enumerate(chain, start=1):
            writer.writerow([
                chain_index,
                step,
                event["id"],
                event["ts"],
                event["host"],
                event["service"],
                event["level"],
                event["type"],
                event["message"],
                event["trace_id"],
                "" if event["duration_ms"] is None else event["duration_ms"],
                "|".join(event["tags"]),
            ])
    return buffer.getvalue()
