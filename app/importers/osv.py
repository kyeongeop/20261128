"""Importer for OSV-style JSON vulnerability advisories."""
from __future__ import annotations

import json
from pathlib import Path

from ..cvss import base_score, severity_from_score
from ..models import (
    AffectedRange,
    NormalizedAdvisory,
    Package,
    Reference,
    Severity,
)
from ..normalize import build_purl
from .base import BaseImporter, ImporterError


class OSVImporter(BaseImporter):
    source = "osv"
    raw_format = "osv-json"
    suffixes = (".json",)

    def parse(self, path: Path) -> list[NormalizedAdvisory]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ImporterError(f"invalid JSON in {path}: {exc}") from exc
        return [self._normalize(data)]

    def _normalize(self, data: dict) -> NormalizedAdvisory:
        if "id" not in data:
            raise ImporterError("OSV record is missing required 'id'")
        cve_id = self._first_alias(data)
        severity, score, vector = self._severity(data.get("severity", []))

        advisory = NormalizedAdvisory(
            source=self.source,
            source_ref=str(data["id"]),
            cve_id=cve_id,
            title=str(data.get("summary") or data["id"]),
            summary=data.get("details") or data.get("summary"),
            severity=severity,
            severity_score=score,
            severity_vector=vector,
            references=[
                Reference(
                    url=ref["url"],
                    kind=ref.get("type", "web"),
                    title=ref.get("summary"),
                )
                for ref in data.get("references", [])
                if ref.get("url")
            ],
            raw=data,
        )

        for affected in data.get("affected", []):
            pkg_info = affected.get("package") or {}
            ecosystem = pkg_info.get("ecosystem", "unknown")
            name = pkg_info.get("name")
            if not name:
                continue
            purl = pkg_info.get("purl") or build_purl(ecosystem, name)
            package = Package(purl=purl, ecosystem=ecosystem, name=name)
            advisory.packages.append(package)
            for rng in self._ranges(affected.get("ranges", [])):
                advisory.add_range(package, rng)
        return advisory

    @staticmethod
    def _first_alias(data: dict) -> str | None:
        for alias in data.get("aliases", []):
            if str(alias).upper().startswith("CVE-"):
                return str(alias).upper()
        return None

    @staticmethod
    def _severity(entries: list[dict]) -> tuple[Severity, float | None, str | None]:
        # Prefer CVSS v3.1, then v3.0, then any entry.
        ordered = sorted(
            entries,
            key=lambda e: 0 if "3.1" in e.get("type", "") else 1,
        )
        for entry in ordered:
            vector = entry.get("score")
            if not vector or not str(vector).startswith("CVSS:3"):
                continue
            try:
                score = base_score(vector)
            except ValueError:
                continue
            return severity_from_score(score), score, vector
        return Severity.UNKNOWN, None, None

    @staticmethod
    def _ranges(ranges: list[dict]) -> list[AffectedRange]:
        result: list[AffectedRange] = []
        for range_spec in ranges:
            events = range_spec.get("events", [])
            introduced = fixed = last_affected = None
            for event in events:
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event:
                    fixed = event["fixed"]
                elif "last_affected" in event:
                    last_affected = event["last_affected"]
            if introduced or fixed or last_affected:
                parts = []
                if introduced and introduced != "0":
                    parts.append(f">= {introduced}")
                if fixed:
                    parts.append(f"< {fixed}")
                if last_affected:
                    parts.append(f"<= {last_affected}")
                result.append(
                    AffectedRange(
                        introduced=introduced if introduced != "0" else None,
                        fixed=fixed,
                        last_affected=last_affected,
                        constraint=", ".join(parts) or "*",
                    )
                )
        return result
