"""Importer protocol shared by all source-specific parsers."""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ..models import NormalizedAdvisory


class ImporterError(ValueError):
    """Raised when a source file cannot be parsed."""


class BaseImporter(ABC):
    """Each importer handles one local data source format."""

    source: str
    raw_format: str
    suffixes: tuple[str, ...]

    @abstractmethod
    def parse(self, path: Path) -> list[NormalizedAdvisory]:
        """Parse a source file into one or more normalized advisories."""

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() in self.suffixes
