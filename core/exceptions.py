"""Exception hierarchy for the unified scanner.

Every exception carries a human-readable message. Callers in
``main.py`` and in the orchestrators use these to decide whether a
failure is fatal or recoverable.
"""
from __future__ import annotations


class ScannerError(Exception):
    """Base class for all scanner-specific errors."""


class RunnerUnavailableError(ScannerError):
    """A scanner binary (Semgrep, Trivy) is missing or broken.

    Orchestrators catch this and continue with the remaining
    runners instead of aborting the whole scan.
    """


class LLMUnavailableError(ScannerError):
    """The LLM endpoint cannot be reached.

    Callers degrade to evidence-only mode.
    """


class PatchValidationError(ScannerError):
    """A generated patch failed validation.

    Raised internally; the analyzer catches it and clears the patch
    rather than propagating.
    """


class ConfigError(ScannerError):
    """Configuration file missing, malformed, or invalid."""


class TargetUnreachable(ScannerError):
    """A DAST target URL could not be reached after retries.

    Raised by ``DastScanner.scan`` after all reachability attempts
    fail. The cloud worker catches this specifically: it marks the
    scan FAILED, shows the reason to the user, and restores the
    trial quota counter so an unreachable URL does not consume a
    paid scan slot.
    """