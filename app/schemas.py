from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.timeutil import parse_timestamp


class IngestEventRequest(BaseModel):
    source_key: str = Field(min_length=1, max_length=80)
    source_name: str = Field(min_length=1, max_length=120)
    source_reliability: float = Field(default=0.5, ge=0, le=1)
    source_event_id: str = Field(min_length=1, max_length=200)
    event_type: str = Field(default="login", min_length=1, max_length=80)
    actor: str = Field(min_length=1, max_length=240)
    occurred_at: str = Field(description="ISO 8601 timestamp with timezone")
    timezone: str | None = Field(default=None, max_length=80)
    fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: str) -> str:
        parse_timestamp(value)
        return value


class DecisionRequest(BaseModel):
    decision: Literal["keep", "split", "unknown"]
    reviewer: str = Field(default="analyst", min_length=1, max_length=120)
    note: str = Field(default="", max_length=2000)

    @field_validator("reviewer")
    @classmethod
    def validate_reviewer(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reviewer must not be blank")
        return value
