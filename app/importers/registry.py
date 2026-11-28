"""Importer registry and high-level import service."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from ..db import upsert_advisory
from ..models import NormalizedAdvisory
from .base import BaseImporter
from .cvrf import CVRFImporter
from .osv import OSVImporter
from .vendor_csv import VendorCSVImporter


def default_importers() -> list[BaseImporter]:
    return [OSVImporter(), CVRFImporter(), VendorCSVImporter()]


@dataclass(slots=True)
class ImportReport:
    files_scanned: int = 0
    files_imported: int = 0
    advisories_created: int = 0
    advisories_updated: int = 0
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "files_scanned": self.files_scanned,
            "files_imported": self.files_imported,
            "advisories_created": self.advisories_created,
            "advisories_updated": self.advisories_updated,
            "skipped": self.skipped,
            "errors": self.errors,
        }


def select_importer(
    path: Path, importers: list[BaseImporter]
) -> BaseImporter | None:
    for importer in importers:
        if importer.supports(path):
            return importer
    return None


def import_path(
    conn: sqlite3.Connection,
    target: str | Path,
    importers: list[BaseImporter] | None = None,
) -> ImportReport:
    """Import a single file or every supported file under a directory.

    Re-importing an already-known ``(source, source_ref)`` updates the row in
    place instead of creating a duplicate case.
    """
    importers = importers or default_importers()
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"import target does not exist: {root}")

    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    report = ImportReport()

    for path in files:
        importer = select_importer(path, importers)
        if importer is None:
            report.skipped.append(str(path))
            continue
        report.files_scanned += 1
        try:
            advisories = importer.parse(path)
        except Exception as exc:
            report.errors.append(f"{path}: {exc}")
            continue
        for advisory in advisories:
            status = _store(conn, advisory, importer)
            if status == "created":
                report.advisories_created += 1
            else:
                report.advisories_updated += 1
        report.files_imported += 1
    return report


def _store(
    conn: sqlite3.Connection,
    advisory: NormalizedAdvisory,
    importer: BaseImporter,
) -> str:
    return upsert_advisory(conn, advisory, raw_format=importer.raw_format)
