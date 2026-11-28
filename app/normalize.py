"""Shared normalization helpers: CPE parsing and PURL construction."""
from __future__ import annotations

from urllib.parse import quote

from .models import AffectedRange, Package

# OSV-style ecosystem -> Package URL type.
ECOSYSTEM_TO_PURL_TYPE = {
    "npm": "npm",
    "pypi": "pypi",
    "rubygems": "gem",
    "maven": "maven",
    "go": "golang",
    "nuget": "nuget",
    "cargo": "cargo",
    "composer": "composer",
    "debian": "deb",
    "ubuntu": "deb",
    "alpine": "apk",
    "rhel": "rpm",
    "centos": "rpm",
    "fedora": "rpm",
}

# CPE part prefix -> coarse ecosystem used when no better hint exists.
CPE_PART_ECOSYSTEM = {"a": "application", "o": "operating-system", "h": "hardware"}


def build_purl(
    ecosystem: str,
    name: str,
    namespace: str | None = None,
    version: str | None = None,
) -> str:
    """Build a Package URL from an ecosystem and package name."""
    purl_type = ECOSYSTEM_TO_PURL_TYPE.get(ecosystem.lower(), ecosystem.lower())
    path = quote(name, safe="")
    if namespace:
        path = f"{quote(namespace, safe='')}/{path}"
    purl = f"pkg:{purl_type}/{path}"
    if version:
        purl = f"{purl}@{quote(version, safe='.')}"
    return purl


def parse_cpe(cpe: str) -> tuple[Package, AffectedRange]:
    """Parse a CPE 2.3 string into a :class:`Package` and version range.

    Only well-formed ``cpe:2.3:...`` strings are supported. Version
    interval attributes (``versionStartIncluding`` etc.) are not part of the
    CPE URI itself, so a versioned CPE yields an equality constraint.
    """
    parts = cpe.split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        raise ValueError(f"unsupported CPE identifier: {cpe!r}")
    part, vendor, product, version = parts[2], parts[3], parts[4], parts[5]
    ecosystem = CPE_PART_ECOSYSTEM.get(part, "application")
    name = product.replace("\\:", ":").replace("\\\\", "\\")
    vendor_clean = vendor if vendor not in ("*", "") else None
    purl = build_purl(ecosystem, name, vendor_clean)
    package = Package(
        purl=purl, ecosystem=ecosystem, name=name, cpe=cpe
    )
    if version in ("*", "-", ""):
        rng = AffectedRange(constraint="*")
    else:
        package.purl = build_purl(ecosystem, name, vendor_clean, version)
        rng = AffectedRange(
            introduced=version, constraint=f"= {version}"
        )
    return package, rng


def merge_ranges(ranges: list[AffectedRange]) -> list[AffectedRange]:
    """Drop duplicate ranges while preserving order."""
    seen: set[tuple] = set()
    unique: list[AffectedRange] = []
    for rng in ranges:
        marker = (
            rng.introduced,
            rng.fixed,
            rng.last_affected,
            rng.constraint,
        )
        if marker not in seen:
            seen.add(marker)
            unique.append(rng)
    return unique
