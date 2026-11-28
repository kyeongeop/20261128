"""Normalized vulnerability advisory domain models.

Every source-specific importer converts its raw records into these
structures, so the rest of the application only deals with one shape.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Unified severity levels, ordered from least to most severe."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"

    @classmethod
    def normalize(cls, value: object) -> "Severity":
        if value is None:
            return cls.UNKNOWN
        if isinstance(value, Severity):
            return value
        text = str(value).strip().lower().replace(" ", "_")
        aliases = {
            "info": cls.NONE,
            "informational": cls.NONE,
            "moderate": cls.MEDIUM,
            "important": cls.HIGH,
            "urgent": cls.HIGH,
            "n/a": cls.UNKNOWN,
            "": cls.UNKNOWN,
        }
        if text in aliases:
            return aliases[text]
        try:
            return cls(text)
        except ValueError:
            return cls.UNKNOWN


@dataclass(slots=True)
class Package:
    """Unified package identifier (PURL plus optional coordinates)."""

    purl: str
    ecosystem: str
    name: str
    cpe: str | None = None


@dataclass(slots=True)
class AffectedRange:
    """Affected version range for one package.

    Introduced/fixed values are stored verbatim; ``constraint`` carries the
    human-readable source expression (e.g. ``< 2.4.1`` or a CPE interval).
    """

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    constraint: str | None = None


@dataclass(slots=True)
class Reference:
    url: str
    kind: str = "web"
    title: str | None = None


@dataclass(slots=True)
class NormalizedAdvisory:
    """Source-agnostic advisory produced by every importer."""

    source: str
    source_ref: str
    cve_id: str | None
    title: str
    summary: str | None
    severity: Severity
    severity_score: float | None
    severity_vector: str | None
    packages: list[Package] = field(default_factory=list)
    affected_ranges: dict[str, list[AffectedRange]] = field(
        default_factory=dict
    )
    references: list[Reference] = field(default_factory=list)
    raw: dict | list | str = field(default_factory=dict)

    def add_range(self, package: Package, rng: AffectedRange) -> None:
        self.affected_ranges.setdefault(package.purl, []).append(rng)
