"""Pydantic 请求与响应模型。"""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import STANCE_REFUTE, STANCE_SUPPORT, STANCE_UNKNOWN


class Stance(str, Enum):
    support = STANCE_SUPPORT
    refute = STANCE_REFUTE
    unknown = STANCE_UNKNOWN


def _non_blank(value: str) -> str:
    if not value or not value.strip():
        raise ValueError("不能为空白字符串")
    return value


class EventCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""
    source: str = ""
    occurred_at: datetime

    _validate_title = field_validator("title")(_non_blank)


class EventUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    source: str | None = None
    occurred_at: datetime | None = None

    _validate_title = field_validator("title")(_non_blank)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    source: str
    occurred_at: datetime
    created_at: datetime
    updated_at: datetime


class HypothesisCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""

    _validate_title = field_validator("title")(_non_blank)


class HypothesisUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None

    _validate_title = field_validator("title")(_non_blank)


class HypothesisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    created_at: datetime
    updated_at: datetime


class AssessmentUpsert(BaseModel):
    event_id: int
    stance: Stance
    reason: str = Field(min_length=1)

    _validate_reason = field_validator("reason")(_non_blank)


class AssessmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hypothesis_id: int
    event_id: int
    stance: Stance
    reason: str
    created_at: datetime
    updated_at: datetime


class TimelineEventOut(BaseModel):
    """假设视图下的单个事件：原始事件字段 + 该假设下的判断（可空）。"""

    event: EventOut
    assessment: AssessmentOut | None


class StanceCount(BaseModel):
    support: int
    refute: int
    unknown: int
    unassessed: int


class HypothesisCard(BaseModel):
    """假设卡片：假设信息、判断统计与带标注的时间线。"""

    hypothesis: HypothesisOut
    counts: StanceCount
    timeline: list[TimelineEventOut]
