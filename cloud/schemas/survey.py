"""Post-trial survey schemas."""
from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class SurveySubmitIn(BaseModel):
    rating: int = Field(ge=1, le=5)
    nps: int = Field(ge=0, le=10)
    reason: str = Field(default="", max_length=100)
    comment: str = Field(default="", max_length=5000)
    would_recommend: bool = False


class SurveyPublicOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    full_name: str
    company: str | None
    submitted_at: datetime | None