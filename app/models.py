"""Normalized event model shared by parsers, preview and storage."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class NormalizedEvent:
    ts: datetime  # timezone-aware, normalized to UTC
    host: str
    event_type: str
    source_type: str  # auth_log | process_events | network_connections
    summary: str
    details: dict = field(default_factory=dict)
    source_path: str = ""
    line_no: int | None = None

    def to_row(self) -> dict:
        import json

        return {
            "ts": self.ts.isoformat(),
            "host": self.host,
            "event_type": self.event_type,
            "source_type": self.source_type,
            "summary": self.summary,
            "details": json.dumps(self.details, ensure_ascii=False, sort_keys=True),
            "source_path": self.source_path,
            "line_no": self.line_no,
        }


@dataclass
class ImportError_:
    """A file or row that could not be imported. Never silently dropped."""

    source_path: str
    stage: str  # detect | parse
    reason: str
    line_no: int | None = None


@dataclass
class FileReport:
    source_path: str
    detected_type: str | None
    field_mapping: dict = field(default_factory=dict)
    timezone: str | None = None
    timezone_source: str | None = None  # detected | assumed
    hosts: list = field(default_factory=list)
    event_types: list = field(default_factory=list)
    event_count: int = 0
    error_count: int = 0
