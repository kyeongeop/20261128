"""Minimal CVSS v3.1 base-score calculator.

Implements the formula from the CVSS v3.1 specification so an advisory that
only carries a vector string can still be mapped to a numeric score and a
qualitative severity. Only the base metrics are required.
"""
from __future__ import annotations

from .models import Severity

_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v3.x vector string into a metric mapping."""
    metrics: dict[str, str] = {}
    parts = [p for p in vector.split("/") if p]
    for part in parts:
        if part.startswith("CVSS:3"):
            continue
        if ":" not in part:
            raise ValueError(f"invalid CVSS metric: {part!r}")
        key, value = part.split(":", 1)
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - metrics.keys()
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {sorted(missing)}")
    return metrics


def base_score(vector: str) -> float:
    """Compute the CVSS v3.1 base score for ``vector``."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"
    pr_table = _WEIGHTS["PR_C"] if scope_changed else _WEIGHTS["PR_U"]

    iss = 1.0 - (
        (1.0 - _WEIGHTS["CIA"][m["C"]])
        * (1.0 - _WEIGHTS["CIA"][m["I"]])
        * (1.0 - _WEIGHTS["CIA"][m["A"]])
    )
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = (
        8.22
        * _WEIGHTS["AV"][m["AV"]]
        * _WEIGHTS["AC"][m["AC"]]
        * pr_table[m["PR"]]
        * _WEIGHTS["UI"][m["UI"]]
    )
    if impact <= 0:
        return 0.0
    if scope_changed:
        score = min(1.08 * (impact + exploitability), 10.0)
    else:
        score = min(impact + exploitability, 10.0)
    # Round up to one decimal place per the specification.
    import math

    return math.ceil(score * 10.0 - 1e-9) / 10.0


def severity_from_score(score: float) -> Severity:
    """Map a CVSS base score to the CVSS v3.1 qualitative rating."""
    if score <= 0.0:
        return Severity.NONE
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL
