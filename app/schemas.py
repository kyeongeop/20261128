"""API 请求与响应模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalystCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=128)


class AnalystOut(BaseModel):
    id: int
    username: str
    display_name: str

    model_config = {"from_attributes": True}


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""


class CaseOut(BaseModel):
    id: int
    title: str
    description: str
    owner_id: int
    status: str


class EventCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""
    occurred_at: str = Field(min_length=1, description="事件发生时间（ISO 8601 字符串）")
    status: str = Field(default="unconfirmed", pattern="^(unconfirmed|confirmed)$")


class EventOut(EventCreate):
    id: int
    case_id: int
    created_by: int


class HypothesisCreate(BaseModel):
    statement: str = Field(min_length=1)
    status: str = Field(
        default="open", pattern="^(open|in_progress|completed|rejected)$"
    )


class HypothesisOut(BaseModel):
    id: int
    case_id: int
    statement: str
    status: str
    created_by: int

    model_config = {"from_attributes": True}


class EvidenceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    status: str = Field(default="pending", pattern="^(pending|collected)$")


class EvidenceOut(BaseModel):
    id: int
    case_id: int
    name: str
    description: str
    status: str
    created_by: int

    model_config = {"from_attributes": True}


class StatusUpdate(BaseModel):
    status: str = Field(min_length=1)


class HandoverCreate(BaseModel):
    incoming_analyst_id: int


class HandoverEntryOut(BaseModel):
    id: int
    section: str
    ref_type: str
    ref_id: int | None
    content: str
    sort_order: int


class NoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class NoteOut(BaseModel):
    id: int
    handover_id: int
    analyst_id: int
    content: str
    created_at: str

    model_config = {"from_attributes": True}


class HandoverOut(BaseModel):
    id: int
    case_id: int
    outgoing_analyst_id: int
    incoming_analyst_id: int
    status: str
    created_at: str
    confirmed_at: str | None
    entries: list[HandoverEntryOut]
    notes: list[NoteOut]
