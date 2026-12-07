"""Auth request/response schemas."""
from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field

from cloud.schemas.trial import TrialOut
from cloud.schemas.user import UserOut


class SignupIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=200)
    full_name: str = Field(default="", max_length=200)
    company: str = Field(default="", max_length=200)
    accept_terms: bool = Field(default=False)


class SignupOut(BaseModel):
    user: UserOut
    trial: TrialOut


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class LoginOut(BaseModel):
    mfa_required: bool = False
    mfa_token: str | None = None
    user: UserOut | None = None
    trial: TrialOut | None = None


class MeOut(BaseModel):
    user: UserOut
    trial: TrialOut


class VerifyEmailIn(BaseModel):
    token: str


class ResendVerificationIn(BaseModel):
    email: EmailStr


class ForgotPasswordIn(BaseModel):
    email: EmailStr


class ResetPasswordIn(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=200)


class MessageOut(BaseModel):
    detail: str