"""Importer for CVRF 1.2 / CSAF-style XML vulnerability advisories.

One CVRF document may contain several ``Vulnerability`` entries; each one
becomes a normalized advisory. Affected products are derived from
``ProductStatuses`` together with the full product tree, preferring CPE
identifiers when a product carries one.
"""
from __future__ import annotations

from pathlib import Path
import xml.etree.ElementTree as ET

from ..cvss import base_score, severity_from_score
from ..models import (
    AffectedRange,
    NormalizedAdvisory,
    Package,
    Reference,
    Severity,
)
from ..normalize import build_purl, parse_cpe
from .base import BaseImporter, ImporterError


class CVRFImporter(BaseImporter):
    source = "cvrf"
    raw_format = "cvrf-xml"
    suffixes = (".xml",)

    def parse(self, path: Path) -> list[NormalizedAdvisory]:
        try:
            tree = ET.parse(path)
        except ET.ParseError as exc:
            raise ImporterError(f"invalid XML in {path}: {exc}") from exc
        root = tree.getroot()
        ns = {"c": root.tag.split("}")[0].strip("{")} if "}" in root.tag else {}

        tracking_id = self._text(root, "c:DocumentTracking/c:Identification/c:ID", ns)
        products = self._collect_products(root, ns)

        advisories: list[NormalizedAdvisory] = []
        for vuln in root.findall("c:Vulnerability", ns):
            advisories.append(
                self._parse_vulnerability(vuln, ns, products, tracking_id)
            )
        if not advisories:
            raise ImporterError(f"CVRF document {path} contains no vulnerabilities")
        return advisories

    def _parse_vulnerability(
        self,
        vuln: ET.Element,
        ns: dict,
        products: dict[str, dict],
        tracking_id: str | None,
    ) -> NormalizedAdvisory:
        cve_node = vuln.find("c:DocumentTitle", ns)
        title = self._text(vuln, "c:Title", ns) or cve_node
        cve_id = None
        for cve in vuln.findall("c:CVE", ns):
            if cve.text:
                cve_id = cve.text.strip().upper()
                break
        source_ref = cve_id or self._ordinal_ref(vuln, tracking_id)

        summary = self._join_notes(vuln, ns, ("Description", "General"))
        severity, score, vector = self._severity(vuln, ns)

        advisory = NormalizedAdvisory(
            source=self.source,
            source_ref=source_ref,
            cve_id=cve_id,
            title=title or source_ref,
            summary=summary,
            severity=severity,
            severity_score=score,
            severity_vector=vector,
            references=self._references(vuln, ns),
            raw=self._element_to_dict(vuln),
        )

        affected_ids = self._affected_product_ids(vuln, ns)
        for product_id in affected_ids:
            product = products.get(product_id)
            if product is None:
                continue
            self._add_product(advisory, product)
        return advisory

    @staticmethod
    def _text(element: ET.Element, xpath: str, ns: dict) -> str | None:
        node = element.find(xpath, ns)
        if node is None or not node.text:
            return None
        return node.text.strip()

    @staticmethod
    def _ordinal_ref(vuln: ET.Element, tracking_id: str | None) -> str:
        ordinal = vuln.get("ord", "")
        return f"{tracking_id or 'CVRF'}#v{ordinal}"

    @staticmethod
    def _join_notes(vuln: ET.Element, ns: dict, titles: tuple[str, ...]) -> str | None:
        texts = []
        for note in vuln.findall("c:Notes/c:Note", ns):
            note_title = note.get("Title", "")
            note_type = note.get("Type", "")
            if not titles or note_title in titles or note_type in titles:
                if note.text:
                    texts.append(note.text.strip())
        return "\n".join(texts) or None

    @staticmethod
    def _severity(vuln: ET.Element, ns: dict) -> tuple[Severity, float | None, str | None]:
        for score_node in vuln.findall("c:CVSSScoreSets/c:ScoreSet", ns):
            vector = CVRFImporter._text(score_node, "c:Vector", ns)
            score_text = CVRFImporter._text(score_node, "c:BaseScore", ns)
            if vector and vector.startswith("CVSS:3"):
                try:
                    score = base_score(vector)
                except ValueError:
                    score = float(score_text) if score_text else None
                if score is not None:
                    return severity_from_score(score), score, vector
            if score_text:
                try:
                    score = float(score_text)
                    return severity_from_score(score), score, vector
                except ValueError:
                    continue
        for threat in vuln.findall("c:Threats/c:Threat", ns):
            description = CVRFImporter._text(threat, "c:Description", ns)
            if description:
                return Severity.normalize(description), None, None
        return Severity.UNKNOWN, None, None

    @staticmethod
    def _references(vuln: ET.Element, ns: dict) -> list[Reference]:
        refs = []
        for ref in vuln.findall("c:References/c:Reference", ns):
            url = ref.get("URL")
            if not url:
                continue
            description = CVRFImporter._text(ref, "c:Description", ns)
            refs.append(Reference(url=url, kind="advisory", title=description))
        return refs

    @staticmethod
    def _affected_product_ids(vuln: ET.Element, ns: dict) -> list[str]:
        ids: list[str] = []
        for status in vuln.findall("c:ProductStatuses/c:Status", ns):
            kind = status.get("Type", "")
            if kind.startswith("Known Affected") or kind == "First Affected":
                for product in status.findall("c:ProductID", ns):
                    if product.text:
                        ids.append(product.text.strip())
        return ids

    @staticmethod
    def _collect_products(root: ET.Element, ns: dict) -> dict[str, dict]:
        products: dict[str, dict] = {}
        for branch in root.iter():
            tag = branch.tag.split("}", 1)[-1]
            if tag != "Branch":
                continue
            full_product = branch.find("c:FullProductName", ns)
            if full_product is None:
                continue
            product_id = full_product.get("ProductID")
            cpe = None
            for identification in branch.findall("c:ProductIdentificationHelpers/*", ns):
                if identification.tag.split("}", 1)[-1] == "ProductIdentificationHelper":
                    cpe = identification.get("CPE")
            if product_id:
                products[product_id] = {
                    "name": (full_product.text or "").strip(),
                    "cpe": cpe,
                }
        return products

    @staticmethod
    def _add_product(advisory: NormalizedAdvisory, product: dict) -> None:
        cpe = product.get("cpe")
        if cpe:
            try:
                package, rng = parse_cpe(cpe)
            except ValueError:
                package = None
            if package is not None:
                existing = next(
                    (
                        candidate
                        for candidate in advisory.packages
                        if candidate.purl == package.purl
                    ),
                    None,
                )
                if existing is not None:
                    advisory.add_range(existing, rng)
                    return
                advisory.packages.append(package)
                advisory.add_range(package, rng)
                return
        name = product["name"]
        package = Package(
            purl=build_purl("application", name),
            ecosystem="application",
            name=name,
        )
        if not any(candidate.purl == package.purl for candidate in advisory.packages):
            advisory.packages.append(package)
            advisory.add_range(package, AffectedRange(constraint="*"))

    @staticmethod
    def _element_to_dict(element: ET.Element) -> dict:
        def convert(node: ET.Element) -> dict:
            tag = node.tag.split("}", 1)[-1]
            result: dict = {"tag": tag, "attrs": dict(node.attrib)}
            children = [convert(child) for child in node]
            if children:
                result["children"] = children
            if node.text and node.text.strip():
                result["text"] = node.text.strip()
            return result

        return convert(element)
