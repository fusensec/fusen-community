"""Support ticket request/response schemas."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


_CATEGORIES = {"question", "bug", "feedback", "billing", "other"}
_STATUSES = {"open", "in_progress", "resolved", "closed"}
_PRIORITIES = {"low", "normal", "high"}


class SupportTicketIn(BaseModel):
    subject: str = Field(min_length=3, max_length=300)
    category: str = Field(default="question", max_length=50)
    message: str = Field(min_length=10, max_length=5000)

    # Only required for anonymous submissions. When the caller is
    # signed in, the server overwrites these with the account
    # values so the user cannot impersonate someone else.
    email: EmailStr | None = None
    full_name: str | None = Field(default=None, max_length=200)
    company: str | None = Field(default=None, max_length=200)


class SupportTicketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    subject: str
    category: str
    message: str
    status: str
    priority: str
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None


class SupportTicketAdminOut(SupportTicketOut):
    email: str
    full_name: str
    company: str
    source: str
    actor_ip: str
    admin_notes: str


class SupportTicketAdminPatch(BaseModel):
    status: str | None = None
    priority: str | None = None
    admin_notes: str | None = None
    
class SupportTicketReplyIn(BaseModel):
    message: str = Field(min_length=1, max_length=10000)