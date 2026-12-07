"""Core domain models and primitives.

This package has no dependencies on any other package in the
project. Everything else imports from here.
"""
from .enums import (
    Severity,
    Verdict,
    Confidence,
    EvidenceType,
    FindingSource,
)
from .models import Finding, ScanSummary, CrawlPage
from .exceptions import (
    ScannerError,
    RunnerUnavailableError,
    LLMUnavailableError,
    PatchValidationError,
    ConfigError,
    TargetUnreachable,
)

__all__ = [
    "Severity",
    "Verdict",
    "Confidence",
    "EvidenceType",
    "FindingSource",
    "Finding",
    "ScanSummary",
    "CrawlPage",
    "ScannerError",
    "RunnerUnavailableError",
    "LLMUnavailableError",
    "PatchValidationError",
    "ConfigError",
    "TargetUnreachable",
]