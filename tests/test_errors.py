import pytest

from app.importers.base import ImporterError
from app.importers.cvrf import CVRFImporter
from app.importers.osv import OSVImporter
from app.importers.registry import import_path


def test_malformed_json_is_reported_as_importer_error(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ImporterError):
        OSVImporter().parse(broken)


def test_malformed_xml_is_reported_as_importer_error(tmp_path):
    broken = tmp_path / "broken.xml"
    broken.write_text("<cvrfdoc><unclosed>", encoding="utf-8")
    with pytest.raises(ImporterError):
        CVRFImporter().parse(broken)


def test_bad_file_does_not_abort_directory_import(db_connection, tmp_path, fixture_paths):
    bad = tmp_path / "bad.json"
    bad.write_text("nope", encoding="utf-8")
    report = import_path(db_connection, tmp_path)
    assert report.advisories_created == 0
    assert len(report.errors) == 1
    assert "bad.json" in report.errors[0]

    # A healthy file in the same directory is still imported.
    healthy = tmp_path / "ok.json"
    healthy.write_text(
        fixture_paths["osv"].read_text(encoding="utf-8"), encoding="utf-8"
    )
    report = import_path(db_connection, tmp_path)
    assert report.advisories_created == 1
    assert len(report.errors) == 1
