"""Source-type, field, timezone and host detection for uploaded files."""

from __future__ import annotations

import csv
import io
import re

SOURCE_AUTH_LOG = "auth_log"
SOURCE_PROCESS_EVENTS = "process_events"
SOURCE_NETWORK_CONNECTIONS = "network_connections"

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

# Canonical field -> accepted header aliases (case-insensitive).
PROCESS_FIELD_ALIASES = {
    "timestamp": ["timestamp", "time", "ts", "datetime", "event_time", "utc_time"],
    "host": ["host", "hostname", "computer", "machine", "device"],
    "pid": ["pid", "process_id"],
    "process": ["process", "process_name", "image", "exe", "binary", "name"],
    "parent": ["parent", "parent_process", "ppid", "parent_image"],
    "user": ["user", "username", "account"],
    "action": ["action", "event", "event_type", "operation"],
    "command_line": ["command_line", "cmdline", "cmd", "command"],
}

NETWORK_FIELD_ALIASES = {
    "timestamp": ["timestamp", "time", "ts", "datetime", "event_time", "utc_time"],
    "host": ["host", "hostname", "computer", "machine", "sensor"],
    "src_ip": ["src_ip", "source_ip", "src", "source", "local_ip"],
    "src_port": ["src_port", "source_port", "sport", "local_port"],
    "dst_ip": ["dst_ip", "dest_ip", "destination_ip", "dst", "destination", "remote_ip"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "dport", "remote_port"],
    "protocol": ["protocol", "proto", "transport"],
    "state": ["state", "status", "action", "direction"],
}

REQUIRED_FIELDS = {
    SOURCE_PROCESS_EVENTS: {"timestamp", "host", "process"},
    SOURCE_NETWORK_CONNECTIONS: {"timestamp", "host", "src_ip", "dst_ip"},
}


def map_fields(header: list[str], aliases: dict[str, list[str]]) -> dict[str, str]:
    """Map canonical field names to actual header columns."""
    lowered = {h.strip().lower(): h for h in header}
    mapping: dict[str, str] = {}
    for canonical, names in aliases.items():
        for name in names:
            if name in lowered:
                mapping[canonical] = lowered[name]
                break
    return mapping


def detect_source(text: str, filename: str = "") -> tuple[str | None, dict, str | None]:
    """Identify the source type of a file.

    Returns (source_type, field_mapping, reject_reason). Exactly one of
    source_type / reject_reason is None.
    """
    sample = text[:65536]
    if not sample.strip():
        return None, {}, "file is empty"

    first_line = sample.splitlines()[0]

    # CSV with a header row?
    if "," in first_line:
        try:
            header = next(csv.reader(io.StringIO(first_line)))
        except csv.Error:
            header = []
        if header:
            proc_map = map_fields(header, PROCESS_FIELD_ALIASES)
            net_map = map_fields(header, NETWORK_FIELD_ALIASES)
            if REQUIRED_FIELDS[SOURCE_NETWORK_CONNECTIONS] <= net_map.keys():
                return SOURCE_NETWORK_CONNECTIONS, net_map, None
            if REQUIRED_FIELDS[SOURCE_PROCESS_EVENTS] <= proc_map.keys():
                return SOURCE_PROCESS_EVENTS, proc_map, None
            missing_proc = sorted(REQUIRED_FIELDS[SOURCE_PROCESS_EVENTS] - proc_map.keys())
            missing_net = sorted(REQUIRED_FIELDS[SOURCE_NETWORK_CONNECTIONS] - net_map.keys())
            return None, {}, (
                "unrecognized CSV schema: cannot identify required fields "
                f"(process events missing {missing_proc}; network connections missing {missing_net})"
            )

    # Syslog-style auth log?
    matches = sum(1 for line in sample.splitlines()[:50] if SYSLOG_RE.match(line))
    if matches >= max(1, len(sample.splitlines()[:50]) // 2):
        return SOURCE_AUTH_LOG, {}, None

    return None, {}, (
        "unrecognized format: not a known CSV schema and does not match "
        "syslog auth-log line format"
    )
