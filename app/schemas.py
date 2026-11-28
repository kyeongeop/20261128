"""Pydantic request/response models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from .enums import (
    AssetExposure,
    DataLevel,
    ExceptionStatus,
    Reachability,
    VulnStatus,
)


class RuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    reachability: Reachability | None = None
    asset_exposure: AssetExposure | None = None
    data_level: DataLevel | None = None
    days: int = Field(ge=0)
    priority: int = 100


class RuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = None
    reachability: Reachability | None = None
    asset_exposure: AssetExposure | None = None
    data_level: DataLevel | None = None
    days: int | None = Field(default=None, ge=0)
    priority: int | None = None
    active: bool | None = None


class RuleOut(BaseModel):
    id: int
    name: str
    description: str
    reachability: str | None
    asset_exposure: str | None
    data_level: str | None
    days: int
    priority: int
    active: bool
    version: int
    created_at: str
    updated_at: str


class ExceptionCreate(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    reason: str = ""
    extension_days: int = Field(ge=0)
    status: ExceptionStatus = ExceptionStatus.ACTIVE
    effective_from: str
    effective_to: str


class ExceptionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=120)
    reason: str | None = None
    extension_days: int | None = Field(default=None, ge=0)
    status: ExceptionStatus | None = None
    effective_from: str | None = None
    effective_to: str | None = None


class ExceptionOut(BaseModel):
    id: int
    title: str
    reason: str
    extension_days: int
    status: str
    effective_from: str
    effective_to: str
    created_at: str


class VulnCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    external_id: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=200)
    severity: str | None = None
    reachability: Reachability
    asset_exposure: AssetExposure
    data_level: DataLevel
    status: VulnStatus = VulnStatus.OPEN
    discovered_at: str
    exception_ids: list[int] = Field(default_factory=list)


class VulnStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: VulnStatus


class PolicyPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reachability: Reachability
    asset_exposure: AssetExposure
    data_level: DataLevel
    anchor_at: str | None = None
    exception_ids: list[int] = Field(default_factory=list)


class RecalcRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = ""
    status: VulnStatus | None = None
    vulnerability_ids: list[int] | None = None
    include_terminal: bool = False


class PolicyMeta(BaseModel):
    policy_version: int
    updated_at: str
