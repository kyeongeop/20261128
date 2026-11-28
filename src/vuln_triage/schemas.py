"""Pydantic request/response models for the triage API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class VulnerabilityRecord(BaseModel):
    external_key: str
    title: str
    package_name: str | None = None
    repository_name: str | None = None
    dedup_key: str
    status: str = "open"
    current_owner: str | None = None
    updated_at: str


class ImportResponse(BaseModel):
    inserted: int
    updated: int
    overrides_preserved: int


class OverrideRequest(BaseModel):
    owner: str
    reason: str | None = None
    set_by: str = Field(default="triage-user")


class OverrideResponse(BaseModel):
    vulnerability_external_key: str
    owner: str
    reason: str | None
    set_by: str
    set_at: str


class Candidate(BaseModel):
    username: str
    display_name: str
    team: str
    score: float
    score_breakdown: dict[str, float]
    signals: list[str]


class Alternative(BaseModel):
    username: str
    display_name: str
    score: float
    reason: str


class SuggestionResponse(BaseModel):
    vulnerability_external_key: str
    dedup_key: str
    suggested_owner: str | None
    source: str
    reason: str
    manual_override: dict | None
    candidates: list[Candidate]
    alternatives: list[Alternative]
