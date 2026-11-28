from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from app.detection import detect_source
from app.parsers import (
    parse_auth_log,
    parse_network_connections,
    parse_process_events,
)

SHANGHAI = ZoneInfo("Asia/Shanghai")


def test_parse_auth_log_classifies_and_collects_bad_lines(fixtures_dir):
    text = (fixtures_dir / "auth.log").read_text()
    events, errors, tz_source = parse_auth_log(text, "auth.log", SHANGHAI, 2026)

    assert tz_source == "assumed"
    assert len(events) == 5
    assert [e.event_type for e in events] == [
        "auth_invalid_user", "auth_success", "session_opened",
        "sudo_command", "session_closed",
    ]
    assert all(e.host == "web-01" for e in events)
    # 09:59:58 +08:00 -> 01:59:58 UTC
    assert events[0].ts == datetime(2026, 11, 28, 1, 59, 58,
                                    tzinfo=timezone.utc)
    assert len(errors) == 1
    assert errors[0].source_path == "auth.log"
    assert errors[0].line_no == 5
    assert errors[0].reason


def test_parse_process_events(fixtures_dir):
    text = (fixtures_dir / "process_events.csv").read_text()
    _, mapping, _ = detect_source(text)
    events, errors, tz_source = parse_process_events(
        text, "process_events.csv", mapping, SHANGHAI)

    assert tz_source == "assumed"
    assert len(events) == 4
    assert events[0].event_type == "process_start"
    assert events[3].event_type == "process_exit"
    assert events[0].details["pid"] == "3120"
    assert events[0].ts == datetime(2026, 11, 28, 2, 0, 5, tzinfo=timezone.utc)
    # The row with 'not-a-timestamp' is kept as an error, not dropped silently.
    assert len(errors) == 1
    assert errors[0].line_no == 6
    assert "not-a-timestamp" in errors[0].reason


def test_parse_network_connections_detects_timezone(fixtures_dir):
    text = (fixtures_dir / "net_connections.csv").read_text()
    _, mapping, _ = detect_source(text)
    events, errors, tz_source = parse_network_connections(
        text, "net_connections.csv", mapping, SHANGHAI)

    assert tz_source == "detected"
    assert not errors
    assert len(events) == 3
    assert events[0].event_type == "connection_established"
    assert events[2].event_type == "connection_failed"
    # 10:00:07+08:00 -> 02:00:07 UTC
    assert events[0].ts == datetime(2026, 11, 28, 2, 0, 7, tzinfo=timezone.utc)
    assert events[0].details["dst_ip"] == "203.0.113.9"
