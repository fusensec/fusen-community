"""Contact form schemas."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class ContactIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=200)
    email: EmailStr
    company: str = Field(min_length=1, max_length=200)
    role: str = Field(default="", max_length=200)
    team_size: str = Field(default="", max_length=50)
    interest: str = Field(default="", max_length=50)
    message: str = Field(default="", max_length=5000)


class ContactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    full_name: str
    email: str
    company: str
    role: str
    team_size: str
    interest: str
    message: str
    status: str
    notes: str
    created_at: datetime
