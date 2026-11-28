"""Domain enumerations used by the fix-deadline policy.

Values are stored in SQLite as their lowercase string names so the
database stays readable without an ORM.
"""

from __future__ import annotations

from enum import Enum


class StrEnum(str, Enum):
    """Enum whose value is a lowercase string and compares to plain str."""

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class Reachability(StrEnum):
    """Whether an attacker path to the asset currently exists."""

    INTERNET = "internet"
    INTERNAL = "internal"
    ISOLATED = "isolated"


class AssetExposure(StrEnum):
    """How exposed the affected asset is."""

    PUBLIC = "public"
    RESTRICTED = "restricted"
    ISOLATED = "isolated"


class DataLevel(StrEnum):
    """Classification of the data processed by the asset."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ExceptionStatus(StrEnum):
    """Lifecycle of an accepted risk exception."""

    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class VulnStatus(StrEnum):
    """Lifecycle of a vulnerability case."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    RISK_ACCEPTED = "risk_accepted"


POLICY_DIMENSIONS = (
    "reachability",
    "asset_exposure",
    "data_level",
)

ENUM_BY_DIMENSION = {
    "reachability": Reachability,
    "asset_exposure": AssetExposure,
    "data_level": DataLevel,
}
