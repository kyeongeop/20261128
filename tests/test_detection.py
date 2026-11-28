from __future__ import annotations

from app.detection import (
    SOURCE_AUTH_LOG,
    SOURCE_NETWORK_CONNECTIONS,
    SOURCE_PROCESS_EVENTS,
    detect_source,
)


def read(fixtures_dir, name):
    return (fixtures_dir / name).read_text()


def test_detect_auth_log(fixtures_dir):
    source_type, mapping, reason = detect_source(read(fixtures_dir, "auth.log"))
    assert source_type == SOURCE_AUTH_LOG
    assert reason is None


def test_detect_process_events_and_map_fields(fixtures_dir):
    source_type, mapping, reason = detect_source(
        read(fixtures_dir, "process_events.csv"))
    assert source_type == SOURCE_PROCESS_EVENTS
    assert mapping["timestamp"] == "utc_time"
    assert mapping["host"] == "computer"
    assert mapping["process"] == "process_name"
    assert mapping["parent"] == "parent_image"
    assert mapping["command_line"] == "cmdline"


def test_detect_network_connections_and_map_fields(fixtures_dir):
    source_type, mapping, reason = detect_source(
        read(fixtures_dir, "net_connections.csv"))
    assert source_type == SOURCE_NETWORK_CONNECTIONS
    assert mapping["src_ip"] == "source_ip"
    assert mapping["dst_port"] == "destination_port"
    assert mapping["protocol"] == "proto"
    assert mapping["state"] == "status"


def test_unknown_csv_schema_is_rejected_with_reason(fixtures_dir):
    source_type, mapping, reason = detect_source(read(fixtures_dir, "mystery.csv"))
    assert source_type is None
    assert "unrecognized CSV schema" in reason


def test_empty_file_is_rejected():
    source_type, _, reason = detect_source("   \n  ")
    assert source_type is None
    assert "empty" in reason
