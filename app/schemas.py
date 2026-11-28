"""FastAPI 请求与响应模型（Pydantic v2）。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


class ContextExceptionIn(BaseModel):
    path_glob: str = Field(..., min_length=1)
    equals: str | None = None
    value_regex: str | None = None
    reason: str = ""


class RuleIn(BaseModel):
    id: str = Field(..., min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    name: str = Field(..., min_length=1)
    rule_type: str = Field(..., pattern=r"^(field|regex)$")
    pattern: str = Field(..., min_length=1)
    replacement_label: str = Field(..., min_length=1)
    enabled: bool = True
    priority: int = 100
    exceptions: list[ContextExceptionIn] = Field(default_factory=list)

    @field_validator("pattern")
    @classmethod
    def validate_pattern(cls, value: str, info) -> str:
        kind = info.data.get("rule_type")
        if kind == "regex":
            import re

            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"非法正则: {exc}") from exc
        return value

    @field_validator("exceptions")
    @classmethod
    def validate_exception_regex(cls, value: list[ContextExceptionIn]):
        import re

        for item in value:
            if item.value_regex:
                try:
                    re.compile(item.value_regex)
                except re.error as exc:
                    raise ValueError(f"例外 value_regex 非法: {exc}") from exc
        return value


class RuleOut(BaseModel):
    id: str
    name: str
    rule_type: str
    pattern: str
    replacement_label: str
    enabled: bool
    priority: int
    exceptions: list[dict[str, Any]]


class IncidentIn(BaseModel):
    incident_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: str = Field(..., pattern=r"^(low|medium|high|critical)$")
    payload: dict[str, Any]


class IncidentOut(BaseModel):
    incident_id: str
    title: str
    severity: str
    created_at: str


class RedactionReport(BaseModel):
    total_replacements: int
    total_exceptions: int
    rule_stats: list[dict[str, Any]]
    exception_samples: list[dict[str, Any]]


class PreviewOut(BaseModel):
    incident_id: str
    redacted_payload: dict[str, Any]
    report: RedactionReport


class ExportOut(BaseModel):
    export_id: int
    incident_id: str
    content_hash: str
    redacted_payload: dict[str, Any]
    report: RedactionReport
    created_at: str


class ExportSummary(BaseModel):
    export_id: int
    incident_id: str
    content_hash: str
    created_at: str
