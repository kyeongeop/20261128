from __future__ import annotations

from evidence_pack import database


def test_seed_loads_incident_and_relations(db_path) -> None:
    with database.connect(db_path) as connection:
        incident = database.fetch_incident(connection, "INC-2026-1127-01")
        assert incident["title"].startswith("Billing service")

        timeline = database.fetch_timeline(connection, "INC-2026-1127-01")
        assert [event["sequence"] for event in timeline] == sorted(
            event["sequence"] for event in timeline
        )
        assert len(timeline) == 6
        assert timeline[0]["action"] == "deploy"

        sources = database.fetch_sources(connection, "INC-2026-1127-01")
        assert len(sources) == 3
        assert sources[0]["config"]["immutable_versioning"] is True

        files = database.fetch_files(connection, "INC-2026-1127-01")
        assert len(files) == 4
        assert all(row["bytes_size"] > 0 for row in files)

        exporter = database.fetch_exporter(connection, "EMP-1042")
        assert exporter["name"] == "Zhang Min"


def test_unknown_incident_raises(db_path) -> None:
    with database.connect(db_path) as connection:
        try:
            database.fetch_incident(connection, "NOPE")
        except KeyError:
            return
        raise AssertionError("expected KeyError for unknown incident")
