"""API key request/response schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ApiKeyCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    scope: Literal["read", "scan", "admin"] = "scan"
    expires_at: Optional[datetime] = None


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    last_four: str
    scope: str
    created_at: datetime
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    revoked_at: Optional[datetime]


class ApiKeyCreatedOut(ApiKeyOut):
    """Returned exactly once, at creation. ``key`` is the plaintext
    and is never returned again.

    If the user loses it, they must create a new one. There is no
    recovery path — that is the point of storing only the hash.
    """
    key: str