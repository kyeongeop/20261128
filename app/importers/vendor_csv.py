"""Importer for vendor-provided CSV advisory feeds.

Vendor column names differ from the unified model, so a field mapping
translates them. A single CSV row describes one package; rows sharing the
same advisory identifier are merged into one normalized advisory.
"""
from __future__ import annotations

import csv
from pathlib import Path

from ..cvss import base_score, severity_from_score
from ..models import (
    AffectedRange,
    NormalizedAdvisory,
    Package,
    Reference,
    Severity,
)
from ..normalize import build_purl, merge_ranges, parse_cpe
from .base import BaseImporter, ImporterError

# Canonical field -> accepted source column headers (case-insensitive).
FIELD_MAPPING: dict[str, tuple[str, ...]] = {
    "advisory_id": ("advisory_id", "advisory", "bulletin_id", "id"),
    "cve_id": ("cve", "cve_id", "cveid"),
    "title": ("title", "advisory_title", "summary_title"),
    "description": ("description", "details", "summary"),
    "ecosystem": ("ecosystem", "package_type", "manager"),
    "package_name": ("package", "package_name", "component", "artifact"),
    "cpe": ("cpe", "cpe23uri", "cpe_uri"),
    "constraint": (
        "affected_constraint",
        "affected_versions",
        "version_constraint",
        "constraint",
    ),
    "fixed_version": ("fixed_version", "fixed_in", "fix_version", "patched_in"),
    "severity": ("severity", "rating", "risk_level"),
    "cvss_vector": ("cvss_vector", "cvss3_vector", "vector"),
    "cvss_score": ("cvss_score", "cvss3_score", "base_score"),
    "references": ("references", "urls", "links", "reference"),
}


class VendorCSVImporter(BaseImporter):
    source = "vendor_csv"
    raw_format = "vendor-csv"
    suffixes = (".csv",)

    def __init__(self, field_mapping: dict[str, tuple[str, ...]] | None = None):
        self.field_mapping = field_mapping or FIELD_MAPPING

    def parse(self, path: Path) -> list[NormalizedAdvisory]:
        with path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise ImporterError(f"CSV file {path} has no header row")
            columns = self._resolve_columns(reader.fieldnames)
            if "advisory_id" not in columns:
                raise ImporterError(
                    f"CSV file {path} lacks a recognizable advisory identifier column"
                )
            advisories: dict[str, NormalizedAdvisory] = {}
            for line_no, row in enumerate(reader, start=2):
                if not any((value or "").strip() for value in row.values()):
                    continue
                advisory_id = (row.get(columns["advisory_id"]) or "").strip()
                if not advisory_id:
                    continue
                advisory = advisories.setdefault(
                    advisory_id, self._new_advisory(advisory_id)
                )
                try:
                    self._merge_row(advisory, row, columns)
                except ImporterError:
                    raise
                except Exception as exc:  # pragma: no cover - defensive
                    raise ImporterError(
                        f"failed to parse {path} line {line_no}: {exc}"
                    ) from exc
        if not advisories:
            raise ImporterError(f"CSV file {path} contains no data rows")
        return list(advisories.values())

    def _resolve_columns(self, fieldnames: list[str]) -> dict[str, str]:
        def normalize(name: str) -> str:
            return "".join(ch for ch in name.strip().lower() if ch.isalnum())

        lowered = {normalize(name): name for name in fieldnames}
        resolved: dict[str, str] = {}
        for canonical, aliases in self.field_mapping.items():
            for alias in aliases:
                normalized_alias = normalize(alias)
                if normalized_alias in lowered:
                    resolved[canonical] = lowered[normalized_alias]
                    break
        return resolved

    @staticmethod
    def _new_advisory(advisory_id: str) -> NormalizedAdvisory:
        return NormalizedAdvisory(
            source=VendorCSVImporter.source,
            source_ref=advisory_id,
            cve_id=None,
            title=advisory_id,
            summary=None,
            severity=Severity.UNKNOWN,
            severity_score=None,
            severity_vector=None,
            raw={},
        )

    def _merge_row(
        self, advisory: NormalizedAdvisory, row: dict, columns: dict[str, str]
    ) -> None:
        def cell(field: str) -> str | None:
            column = columns.get(field)
            if column is None:
                return None
            value = row.get(column)
            value = value.strip() if isinstance(value, str) else value
            return value or None

        advisory.raw.setdefault("rows", []).append(dict(row))

        cve = cell("cve_id")
        if cve and advisory.cve_id is None:
            advisory.cve_id = cve.upper()
        title = cell("title")
        if title:
            advisory.title = title
        description = cell("description")
        if description and advisory.summary is None:
            advisory.summary = description

        severity, score, vector = self._resolve_severity(cell)
        if severity is not Severity.UNKNOWN or score is not None:
            advisory.severity = severity
            advisory.severity_score = score
            advisory.severity_vector = vector

        for url in self._split_urls(cell("references")):
            if not any(ref.url == url for ref in advisory.references):
                advisory.references.append(Reference(url=url, kind="vendor"))

        package = self._resolve_package(cell)
        if package is None:
            return
        if not any(existing.purl == package.purl for existing in advisory.packages):
            advisory.packages.append(package)
        rng = self._resolve_range(cell)
        existing = advisory.affected_ranges.setdefault(package.purl, [])
        merged = merge_ranges([*existing, rng])
        advisory.affected_ranges[package.purl] = merged

    @staticmethod
    def _resolve_severity(cell) -> tuple[Severity, float | None, str | None]:
        vector = cell("cvss_vector")
        score_text = cell("cvss_score")
        try:
            score = float(score_text) if score_text else None
        except ValueError:
            score = None
        if vector and vector.startswith("CVSS:3"):
            try:
                computed = base_score(vector)
                return severity_from_score(computed), score or computed, vector
            except ValueError:
                pass
        if score is not None:
            return severity_from_score(score), score, vector
        return Severity.normalize(cell("severity")), None, vector

    @staticmethod
    def _resolve_package(cell) -> Package | None:
        cpe = cell("cpe")
        if cpe:
            package, _ = parse_cpe(cpe)
            return package
        name = cell("package_name")
        if not name:
            return None
        ecosystem = cell("ecosystem") or "application"
        return Package(
            purl=build_purl(ecosystem, name), ecosystem=ecosystem, name=name
        )

    @staticmethod
    def _resolve_range(cell) -> AffectedRange:
        fixed = cell("fixed_version")
        constraint = cell("constraint")
        introduced = None
        last_affected = None
        if constraint:
            normalized = constraint.replace(";", ",")
            for part in normalized.split(","):
                part = part.strip()
                if part.startswith(">="):
                    introduced = part[2:].strip()
                elif part.startswith("<="):
                    last_affected = part[2:].strip()
                elif part.startswith("<"):
                    fixed = fixed or part[1:].strip()
        if not constraint and fixed:
            constraint = f"< {fixed}"
        return AffectedRange(
            introduced=introduced,
            fixed=fixed,
            last_affected=last_affected,
            constraint=constraint,
        )

    @staticmethod
    def _split_urls(value: str | None) -> list[str]:
        if not value:
            return []
        separators = [";", "|", " "]
        urls = [value]
        for separator in separators:
            urls = [piece for url in urls for piece in url.split(separator)]
        return [url.strip() for url in urls if url.strip().startswith(("http://", "https://"))]
