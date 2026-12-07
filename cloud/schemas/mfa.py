"""MFA (TOTP) request/response schemas."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class MFASetupOut(BaseModel):
    """Returned when the user first starts MFA setup.

    ``backup_codes`` is shown exactly once. The user must save them.
    The server only stores their hashes.
    """
    secret: str
    otpauth_url: str
    qr_data_url: str
    backup_codes: list[str]


class MFAEnableIn(BaseModel):
    """Enable MFA by confirming a code against the pending secret."""
    code: str = Field(min_length=6, max_length=10)


class MFADisableIn(BaseModel):
    """Disable MFA. Requires the account password."""
    password: str = Field(min_length=1, max_length=200)


class MFAVerifyIn(BaseModel):
    """Second step of login. ``code`` can be a 6-digit TOTP or a
    backup code."""
    mfa_token: str
    code: str = Field(min_length=6, max_length=12)


class MFAStatusOut(BaseModel):
    enabled: bool
    verified_at: datetime | None = None
    backup_codes_remaining: int = 0