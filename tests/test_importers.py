from app.importers.cvrf import CVRFImporter
from app.importers.osv import OSVImporter
from app.importers.vendor_csv import VendorCSVImporter
from app.models import Severity


def test_osv_importer_normalizes_package_ranges_and_severity(fixture_paths):
    advisories = OSVImporter().parse(fixture_paths["osv"])
    assert len(advisories) == 1
    advisory = advisories[0]

    assert advisory.source == "osv"
    assert advisory.source_ref == "GHSA-aaaa-bbbb-cccc"
    assert advisory.cve_id == "CVE-2026-9001"
    assert advisory.severity is Severity.CRITICAL
    assert advisory.severity_score == 9.8

    purls = {package.purl for package in advisory.packages}
    assert purls == {
        "pkg:npm/acme-router",
        "pkg:npm/acme-router-legacy",
    }
    router = next(
        package for package in advisory.packages if package.name == "acme-router"
    )
    ranges = advisory.affected_ranges[router.purl]
    assert ranges[0].fixed == "2.4.1"
    assert ranges[0].constraint == "< 2.4.1"

    assert any(
        ref.url.endswith("GHSA-aaaa-bbbb-cccc") for ref in advisory.references
    )
    assert advisory.raw["id"] == "GHSA-aaaa-bbbb-cccc"


def test_cvrf_importer_splits_vulnerabilities_and_uses_cpe(fixture_paths):
    advisories = CVRFImporter().parse(fixture_paths["cvrf"])
    assert len(advisories) == 2

    cve_advisory = next(item for item in advisories if item.cve_id == "CVE-2026-9002")
    assert cve_advisory.source_ref == "CVE-2026-9002"
    assert cve_advisory.severity is Severity.HIGH
    assert cve_advisory.severity_score == 8.1
    assert len(cve_advisory.packages) == 2
    gateway = next(
        package for package in cve_advisory.packages if package.name == "gateway"
    )
    assert gateway.cpe == "cpe:2.3:a:acme:gateway:7.2:*:*:*:*:*:*:*"
    assert gateway.purl == "pkg:application/acme/gateway@7.2"
    assert cve_advisory.affected_ranges[gateway.purl][0].introduced == "7.2"
    assert any(
        ref.url == "https://security.example.com/bulletins/ACME-SB-2026-11"
        for ref in cve_advisory.references
    )

    ordinal = next(item for item in advisories if item.cve_id is None)
    assert ordinal.source_ref == "ACME-SB-2026-11#v2"
    assert ordinal.severity is Severity.LOW
    assert ordinal.packages[0].name == "Acme Gateway 7.x"


def test_vendor_csv_merges_rows_and_applies_field_mapping(fixture_paths):
    advisories = VendorCSVImporter().parse(fixture_paths["csv"])
    assert len(advisories) == 2

    merged = next(item for item in advisories if item.source_ref == "VND-2026-042")
    assert merged.cve_id == "CVE-2026-9003"
    assert merged.severity is Severity.HIGH
    assert merged.severity_score == 7.1
    assert len(merged.packages) == 2
    pypi_pkg = next(
        package for package in merged.packages if package.ecosystem == "pypi"
    )
    assert pypi_pkg.purl == "pkg:pypi/internal-reportlib"
    rng = merged.affected_ranges[pypi_pkg.purl][0]
    assert rng.introduced == "3.0"
    assert rng.fixed == "3.4.2"

    cpe_pkg = next(package for package in merged.packages if package.cpe)
    assert cpe_pkg.ecosystem == "operating-system"
    assert merged.raw["rows"][0]["BulletinID"] == "VND-2026-042"
    assert merged.references[0].url == "https://vendor.example.com/advisories/VND-2026-042"

    second = next(item for item in advisories if item.source_ref == "VND-2026-043")
    assert second.severity is Severity.HIGH
    assert second.severity_score == 7.5
    npm_pkg = second.packages[0]
    assert npm_pkg.purl == "pkg:npm/cache-demon"
    assert second.affected_ranges[npm_pkg.purl][0].fixed == "1.2.0"
