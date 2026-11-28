from pydantic import BaseModel, Field


class CorrectionRequest(BaseModel):
    offset_ms: int = Field(ge=-86_400_000, le=86_400_000)
    confidence_ms: int = Field(default=250, ge=0, le=3_600_000)
    note: str = Field(default="", max_length=240)
