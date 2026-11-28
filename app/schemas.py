"""FastAPI 请求/响应模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field


class VulnInput(BaseModel):
    cve: str
    package: str
    function: str = Field(description="点分隔限定名, 如 vulnlib.danger.run")


class TriageRequest(BaseModel):
    source_root: str = Field(description="被分析项目的源码目录")
    entry_points: list[str] = Field(
        description="入口, 形如 'main' 或 'main:handler'"
    )
    vulnerabilities: list[VulnInput]


class FindingOut(BaseModel):
    id: int
    triage_id: int
    cve: str
    package: str
    function: str
    verdict: str
    path: list[str]
    reason: str


class TriageSummary(BaseModel):
    id: int
    source_root: str
    entry_points: list[str]
    created_at: str


class TriageDetail(TriageSummary):
    findings: list[FindingOut]
