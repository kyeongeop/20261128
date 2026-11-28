"""Per-source parsers that normalize records into NormalizedEvent objects."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from zoneinfo import ZoneInfo

from .detection import (
    SOURCE_AUTH_LOG,
    SOURCE_NETWORK_CONNECTIONS,
    SOURCE_PROCESS_EVENTS,
    SYSLOG_RE,
)
from .models import ImportError_, NormalizedEvent

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_timestamp(raw: str, default_tz: ZoneInfo) -> tuple[datetime, str]:
    """Parse a timestamp. Returns (aware UTC datetime, timezone_source)."""
    raw = raw.strip()
    if raw.isdigit():
        return datetime.fromtimestamp(int(raw), tz=ZoneInfo("UTC")), "detected"
    iso = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"unparseable timestamp: {raw!r}")
    if dt.tzinfo is None:
        return dt.replace(tzinfo=default_tz).astimezone(ZoneInfo("UTC")), "assumed"
    return dt.astimezone(ZoneInfo("UTC")), "detected"


def classify_auth(message: str, proc: str) -> str:
    msg = message.lower()
    if "invalid user" in msg:
        return "auth_invalid_user"
    if "failed password" in msg or "authentication failure" in msg:
        return "auth_failed"
    if "accepted password" in msg or "accepted publickey" in msg:
        return "auth_success"
    if "session opened" in msg:
        return "session_opened"
    if "session closed" in msg:
        return "session_closed"
    if proc.startswith("sudo") or "command" in msg and "sudo" in msg:
        return "sudo_command"
    return "auth_other"


def classify_process(action: str) -> str:
    a = action.strip().lower()
    if a in {"start", "started", "launch", "launched", "create", "created", "exec"}:
        return "process_start"
    if a in {"exit", "exited", "stop", "stopped", "terminate", "terminated", "kill"}:
        return "process_exit"
    return "process_event"


def classify_network(state: str) -> str:
    s = state.strip().lower()
    if s in {"established", "connected", "success", "allow", "allowed"}:
        return "connection_established"
    if s in {"failed", "refused", "denied", "blocked", "reset", "timeout"}:
        return "connection_failed"
    if s in {"listen", "listening"}:
        return "connection_listen"
    return "connection_event"


def parse_auth_log(text: str, source_path: str, default_tz: ZoneInfo,
                   default_year: int) -> tuple[list[NormalizedEvent], list[ImportError_], str]:
    events: list[NormalizedEvent] = []
    errors: list[ImportError_] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        m = SYSLOG_RE.match(line)
        if not m:
            errors.append(ImportError_(source_path, "parse",
                                       "line does not match syslog auth format", line_no))
            continue
        try:
            naive = datetime(default_year, MONTHS[m["mon"]], int(m["day"]),
                             *map(int, m["time"].split(":")))
        except (KeyError, ValueError) as exc:
            errors.append(ImportError_(source_path, "parse", f"bad timestamp: {exc}", line_no))
            continue
        ts = naive.replace(tzinfo=default_tz).astimezone(ZoneInfo("UTC"))
        msg, proc = m["msg"], m["proc"]
        events.append(NormalizedEvent(
            ts=ts, host=m["host"], event_type=classify_auth(msg, proc),
            source_type=SOURCE_AUTH_LOG, summary=f"{proc}: {msg}",
            details={"process": proc, "pid": m["pid"], "message": msg},
            source_path=source_path, line_no=line_no))
    return events, errors, "assumed"


def _parse_csv(text: str, source_path: str, source_type: str,
               field_mapping: dict, default_tz: ZoneInfo,
               build) -> tuple[list[NormalizedEvent], list[ImportError_], str]:
    events: list[NormalizedEvent] = []
    errors: list[ImportError_] = []
    tz_source = "assumed"
    reader = csv.DictReader(io.StringIO(text))
    for line_no, row in enumerate(reader, start=2):
        get = lambda f: (row.get(field_mapping.get(f, ""), "") or "").strip()
        try:
            ts, row_tz = parse_timestamp(get("timestamp"), default_tz)
        except ValueError as exc:
            errors.append(ImportError_(source_path, "parse", str(exc), line_no))
            continue
        if row_tz == "detected":
            tz_source = "detected"
        host = get("host") or "unknown"
        try:
            events.append(build(ts, host, get, row, line_no))
        except (KeyError, ValueError) as exc:
            errors.append(ImportError_(source_path, "parse", f"bad row: {exc}", line_no))
    return events, errors, tz_source


def parse_process_events(text: str, source_path: str, field_mapping: dict,
                         default_tz: ZoneInfo):
    def build(ts, host, get, row, line_no):
        action = get("action")
        details = {k: get(k) for k in
                   ("pid", "process", "parent", "user", "command_line") if get(k)}
        return NormalizedEvent(
            ts=ts, host=host, event_type=classify_process(action),
            source_type=SOURCE_PROCESS_EVENTS,
            summary=f"{get('process') or 'process'} {action or 'event'}",
            details=details, source_path=source_path, line_no=line_no)

    return _parse_csv(text, source_path, SOURCE_PROCESS_EVENTS,
                      field_mapping, default_tz, build)


def parse_network_connections(text: str, source_path: str, field_mapping: dict,
                              default_tz: ZoneInfo):
    def build(ts, host, get, row, line_no):
        state = get("state")
        details = {k: get(k) for k in
                   ("src_ip", "src_port", "dst_ip", "dst_port", "protocol") if get(k)}
        return NormalizedEvent(
            ts=ts, host=host, event_type=classify_network(state),
            source_type=SOURCE_NETWORK_CONNECTIONS,
            summary=f"{get('src_ip')}:{get('src_port')} -> "
                    f"{get('dst_ip')}:{get('dst_port')} {state or ''}".strip(),
            details=details, source_path=source_path, line_no=line_no)

    return _parse_csv(text, source_path, SOURCE_NETWORK_CONNECTIONS,
                      field_mapping, default_tz, build)
