"""Enumerations used by the cloud platform models."""
from __future__ import annotations

from enum import Enum


class UserStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DELETED = "deleted"


class TrialStatus(str, Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    CONVERTED = "converted"
    CANCELLED = "cancelled"


class ScanType(str, Enum):
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    SECRETS = "secrets"
    COMBINED = "combined"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


class SourceType(str, Enum):
    UPLOAD = "upload"
    URL = "url"


class AbuseReason(str, Enum):
    DISPOSABLE_EMAIL = "disposable_email"
    RATE_LIMIT = "rate_limit"
    CAPTCHA_FAIL = "captcha_fail"
    BLOCKED_TARGET = "blocked_target"
