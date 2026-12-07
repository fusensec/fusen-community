"""Enumerations shared across SAST, DAST, and correlation.

All enums inherit from ``str`` so they serialize naturally to JSON
and compare cleanly against raw string values coming out of the
underlying scanners (Semgrep, Trivy, Playwright).
"""
from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Normalized severity levels.

    SAST tools emit ``CRITICAL``; DAST tools emit ``Critical``. Both
    collapse to the same enum member here.
    """

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_any(cls, value: object) -> "Severity":
        """Map a scanner-emitted severity string to a member.

        Accepts mixed case, whitespace, and unknown values. Unknown
        values map to ``UNKNOWN`` rather than raising, because a
        scanner upgrade must not crash the pipeline.
        """
        if value is None:
            return cls.UNKNOWN
        text = str(value).strip().upper()
        if not text:
            return cls.UNKNOWN
        try:
            return cls(text)
        except ValueError:
            return cls.UNKNOWN


class Verdict(str, Enum):
    """Triage verdict for a finding."""

    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN = "UNCERTAIN"
    ERROR = "ERROR"

    @classmethod
    def from_any(cls, value: object) -> "Verdict":
        """Normalize an LLM verdict string.

        Handles common aliases emitted by language models
        (``TP``, ``FP``, ``TRUE``, ``FALSE``, ``UNKNOWN``).
        """
        if value is None:
            return cls.UNCERTAIN
        text = str(value).strip().upper().replace(" ", "_")
        aliases = {
            "TP": cls.TRUE_POSITIVE,
            "TRUE": cls.TRUE_POSITIVE,
            "TRUE_POSITIVE": cls.TRUE_POSITIVE,
            "FP": cls.FALSE_POSITIVE,
            "FALSE": cls.FALSE_POSITIVE,
            "FALSE_POSITIVE": cls.FALSE_POSITIVE,
            "UNCERTAIN": cls.UNCERTAIN,
            "UNKNOWN": cls.UNCERTAIN,
            "NEEDS_REVIEW": cls.UNCERTAIN,
            "ERROR": cls.ERROR,
        }
        return aliases.get(text, cls.UNCERTAIN)


class Confidence(str, Enum):
    """Human-readable confidence level."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_any(cls, value: object) -> "Confidence":
        """Normalize confidence aliases."""
        if value is None:
            return cls.UNKNOWN
        text = str(value).strip().upper()
        aliases = {
            "VERY_HIGH": cls.HIGH,
            "CERTAIN": cls.HIGH,
            "HIGH": cls.HIGH,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "LOW": cls.LOW,
            "VERY_LOW": cls.LOW,
            "NONE": cls.LOW,
        }
        return aliases.get(text, cls.UNKNOWN)


class EvidenceType(str, Enum):
    """How a finding was confirmed.

    SAST findings are always ``STATIC``. DAST findings are ``VISUAL``
    (payload reflected / executed) or ``TIMING`` (response delta).
    """

    STATIC = "static"
    VISUAL = "visual"
    TIMING = "timing"
    OOB = "oob"


class FindingSource(str, Enum):
    """Which scanner produced a finding."""

    SAST = "SAST"
    SCA = "SCA"
    SECRET = "SECRET"
    DAST = "DAST"