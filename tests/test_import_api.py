from __future__ import annotations

from conftest import upload_files

ALL_FILES = ["auth.log", "process_events.csv", "net_connections.csv",
             "mystery.csv", "unknown.bin"]


def do_preview(client, *names):
    return client.post(
        "/imports/preview",
        files=upload_files(*names),
        data={"default_timezone": "Asia/Shanghai", "default_year": "2026"},
    )


def test_full_wizard_flow(client):
    case = client.post("/cases", data={"name": "INC-0042"}).json()
    case_id = case["case_id"]

    resp = do_preview(client, *ALL_FILES)
    assert resp.status_code == 201
    body = resp.json()
    session_id = body["session_id"]

    # Per-file detection reports.
    reports = {f["source_path"]: f for f in body["files"]}
    assert reports["auth.log"]["detected_type"] == "auth_log"
    assert reports["auth.log"]["timezone_source"] == "assumed"
    assert reports["auth.log"]["hosts"] == ["web-01"]
    assert "sudo_command" in reports["auth.log"]["event_types"]
    assert reports["process_events.csv"]["detected_type"] == "process_events"
    assert reports["net_connections.csv"]["timezone_source"] == "detected"
    assert reports["mystery.csv"]["detected_type"] is None
    assert reports["unknown.bin"]["detected_type"] is None

    # Merged timeline preview: 5 auth + 4 process + 3 network events, sorted.
    timeline = body["timeline"]
    assert len(timeline) == 12
    stamps = [e["ts"] for e in timeline]
    assert stamps == sorted(stamps)
    assert {e["source_type"] for e in timeline} == {
        "auth_log", "process_events", "network_connections"}

    # Unrecognized files and bad rows keep path + reason; nothing dropped.
    errors = body["errors"]
    by_path = {}
    for e in errors:
        by_path.setdefault(e["source_path"], []).append(e)
    assert by_path["unknown.bin"][0]["stage"] == "detect"
    assert "not UTF-8" in by_path["unknown.bin"][0]["reason"]
    assert "unrecognized CSV schema" in by_path["mystery.csv"][0]["reason"]
    assert by_path["auth.log"][0]["line_no"] == 5
    assert by_path["process_events.csv"][0]["line_no"] == 6

    # Errors are also queryable after the fact.
    persisted = client.get(f"/imports/{session_id}/errors").json()["errors"]
    assert len(persisted) == len(errors)

    # Commit writes the previewed timeline into the case.
    result = client.post(
        f"/cases/{case_id}/imports/{session_id}/commit").json()
    assert result["committed"] == 12

    case_timeline = client.get(f"/cases/{case_id}/timeline").json()["timeline"]
    assert len(case_timeline) == 12
    assert [e["ts"] for e in case_timeline] == stamps

    # Committing twice does not duplicate events.
    again = client.post(
        f"/cases/{case_id}/imports/{session_id}/commit").json()
    assert again["already_committed"] is True
    assert len(client.get(f"/cases/{case_id}/timeline").json()["timeline"]) == 12


def test_preview_without_commit_leaves_case_empty(client):
    case_id = client.post("/cases", data={"name": "INC-0001"}).json()["case_id"]
    do_preview(client, "auth.log")
    assert client.get(f"/cases/{case_id}/timeline").json()["timeline"] == []


def test_invalid_timezone_rejected(client):
    resp = client.post(
        "/imports/preview",
        files=upload_files("auth.log"),
        data={"default_timezone": "Not/AZone"},
    )
    assert resp.status_code == 422


def test_commit_unknown_session_or_case(client):
    case_id = client.post("/cases", data={"name": "INC-0002"}).json()["case_id"]
    session_id = do_preview(client, "auth.log").json()["session_id"]
    assert client.post(f"/cases/{case_id}/imports/9999/commit").status_code == 404
    assert client.post(
        f"/cases/9999/imports/{session_id}/commit").status_code == 404
