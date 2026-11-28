import json

from app.importers.registry import import_path
from app.repository import count_advisories, get_advisory, list_advisories


def test_importing_all_sources_persists_unified_cases(db_connection, fixture_paths):
    report = import_path(db_connection, fixture_paths["root"])
    assert report.errors == []
    # 1 OSV + 2 CVRF + 2 CSV advisories.
    assert report.advisories_created == 5
    assert count_advisories(db_connection) == 5


def test_reimport_updates_instead_of_creating_duplicates(db_connection, fixture_paths):
    first = import_path(db_connection, fixture_paths["root"])
    second = import_path(db_connection, fixture_paths["root"])

    assert first.advisories_created == 5
    assert second.advisories_created == 0
    assert second.advisories_updated == 5
    assert count_advisories(db_connection) == 5


def test_reimport_same_file_twice_keeps_single_case(db_connection, fixture_paths):
    import_path(db_connection, fixture_paths["osv"])
    import_path(db_connection, fixture_paths["osv"])

    advisory = get_advisory(
        db_connection, "osv", "GHSA-aaaa-bbbb-cccc"
    )
    assert advisory is not None
    assert advisory["cve_id"] == "CVE-2026-9001"
    assert len(advisory["packages"]) == 2


def test_raw_record_is_retained_verbatim(db_connection, fixture_paths):
    import_path(db_connection, fixture_paths["osv"])
    advisory = get_advisory(
        db_connection, "osv", "GHSA-aaaa-bbbb-cccc"
    )
    raw = advisory["raw_record"]
    assert raw["id"] == "GHSA-aaaa-bbbb-cccc"
    assert json.dumps(raw)  # raw record is JSON-serializable

    import_path(db_connection, fixture_paths["csv"])
    csv_advisory = get_advisory(
        db_connection, "vendor_csv", "VND-2026-042"
    )
    assert len(csv_advisory["raw_record"]["rows"]) == 2


def test_filtering_by_cve_and_severity(db_connection, fixture_paths):
    import_path(db_connection, fixture_paths["root"])

    cve_hits = list_advisories(db_connection, cve_id="cve-2026-9001")
    assert len(cve_hits) == 1
    assert cve_hits[0]["source_ref"] == "GHSA-aaaa-bbbb-cccc"

    critical = list_advisories(db_connection, severity="critical")
    assert {item["source_ref"] for item in critical} == {"GHSA-aaaa-bbbb-cccc"}

    high = list_advisories(db_connection, severity="high")
    assert {item["source_ref"] for item in high} == {
        "CVE-2026-9002",
        "VND-2026-042",
        "VND-2026-043",
    }
