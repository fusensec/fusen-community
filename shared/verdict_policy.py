"""Single source of truth for turning detector evidence into published results.

Historically the severity/verdict decisions were spread across a dozen call
sites (``dast/scanner.py``, ``sast/analyzers/llm_analyzer.py``,
``sast/orchestrator.py``, ``shared/severity.py`` ...).  Several of those
sites deliberately downgraded or dropped findings based on confidence,
which made reports inaccurate and the product untrustworthy.

This module centralises those decisions.  Two modes exist:

``honest``  (default)
    A detector's declared severity is never lowered because of confidence,
    and findings are never silently dropped.  Unconfirmed blind probes are
    reported as UNCERTAIN with their original severity and an explicit
    ``filter_reason`` so the reader can judge them.

``conservative``
    Legacy behaviour kept behind an explicit switch for deployments that
    deliberately want the old caps.  Nothing here is implicit.

Configure with ``SCANNER_RESULT_POLICY=honest|conservative`` or
``settings.result_policy``.
"""
from __future__ import annotations

import os
from typing import Any, Mapping

_POLICY_ENV = "SCANNER_RESULT_POLICY"
_VALID_MODES = ("honest", "conservative")


def mode(*, settings: Any | None = None) -> str:
    """Return the active policy mode."""
    configured = ""
    if settings is not None:
        configured = str(getattr(settings, "result_policy", "") or "")
    configured = configured or os.getenv(_POLICY_ENV, "")
    configured = configured.strip().lower()
    return configured if configured in _VALID_MODES else "honest"


def is_honest(*, settings: Any | None = None) -> bool:
    """True when honest reporting is active."""
    return mode(settings=settings) == "honest"


def unconfirmed_oob_reason(finding: Any) -> str:
    """Return the filter reason for an unconfirmed OOB finding.

    The reason is derived from ``oob_poll_status`` so the report never
    claims "no callback" for a probe that was never polled, and never
    conflates a DNS-only lookup with a real callback.
    """
    status = str(getattr(finding, "oob_poll_status", "") or "").lower()
    if status == "dns_only":
        return "oob-dns-only"
    if status == "no_callback":
        return "oob-no-callback"
    return "oob-not-polled"


def severity_for(
    declared: str,
    *,
    evidence_type: str = "static",
    confidence_score: int | None = None,
    oob_confirmed: bool = False,
    settings: Any | None = None,
) -> str:
    """Return the severity a detector's result should be published with.

    In honest mode the declared severity is preserved verbatim: confidence
    is a property of the *evidence*, not of the *risk*, and must never be
    used to silently downgrade a finding.  Conservative mode retains the
    historical confidence-based caps.
    """
    declared = str(declared or "UNKNOWN").upper()
    if is_honest(settings=settings):
        return declared

    # Legacy conservative behaviour, explicit and opt-in.
    conf = int(confidence_score or 0)
    if evidence_type == "timing":
        return "MEDIUM" if conf < 80 else declared
    if not oob_confirmed and evidence_type == "oob" and conf < 90:
        return {"CRITICAL": "HIGH", "HIGH": "MEDIUM"}.get(declared, declared)
    return declared


def llm_verdict(data: Mapping[str, Any], *, settings: Any | None = None) -> str:
    """Return the verdict for an LLM triage response.

    In honest mode the model's categorical verdict is authoritative; the
    numeric ``fp_probability`` is diagnostic only and must not overwrite a
    categorical answer (the old ``fp >= 65`` override).
    """
    verdict = str(data.get("verdict") or "UNCERTAIN").upper()
    if is_honest(settings=settings):
        return verdict
    fp = int(data.get("fp_probability") or 0)
    if fp >= 65:
        return "FALSE_POSITIVE"
    return verdict


def apply_unconfirmed_oob(
    finding: Any,
    *,
    reason: str = "oob-no-callback",
    settings: Any | None = None,
) -> None:
    """Mark a blind/OOB probe that was not confirmed.

    ``reason`` distinguishes the honest cases:

    * ``oob-no-callback`` — the collaborator was polled and no
      interaction of any kind arrived.
    * ``oob-dns-only`` — a DNS lookup was observed but no HTTP/TCP
      callback; consistent with resolver prefetch, not exploitation.
    * ``oob-not-polled`` — the probe was submitted but never polled
      (collaborator unavailable, or no pending correlations).

    Honest mode keeps the declared severity, sets an UNCERTAIN verdict and
    leaves the finding in the main list with an explicit reason.  It is no
    longer rewritten to INFO or locked.
    """
    if not hasattr(finding, "verdict"):
        return
    if is_honest(settings=settings):
        finding.verdict = "UNCERTAIN"
        finding.confidence = "LOW"
        finding.confidence_score = 30
        finding.filter_reason = reason
        return
    # Legacy behaviour (opt-in only).
    finding._original_severity = finding.severity
    finding.severity = "INFO"
    finding.severity_locked = True
    finding.verdict = "UNCERTAIN"
    finding.confidence = "LOW"
    finding.confidence_score = 0
    finding.filter_reason = reason


def should_drop_on_llm(data: Mapping[str, Any], *, settings: Any | None = None) -> bool:
    """Whether an LLM-flagged false positive may be removed entirely."""
    if is_honest(settings=settings):
        return False
    return int(data.get("fp_probability") or 0) >= 65


def is_exportable(finding: Any, *, settings: Any | None = None) -> bool:
    """Whether a finding may appear in machine/CI export."""
    if is_honest(settings=settings):
        # Everything is exported.  Review-worthy findings carry a
        # filter_reason / verdict that downstream consumers can act on.
        return True
    return getattr(finding, "filter_reason", None) not in (
        "unreachable",
        "sca-unused",
    )


def filtered_count_threshold_aware(*, settings: Any | None = None) -> bool:
    """Whether filtered findings count toward the scan gate.

    Honest mode always counts them; a scan cannot pass its threshold while
    high-severity probes were silently dropped.
    """
    return is_honest(settings=settings)


__all__ = [
    "mode",
    "is_honest",
    "severity_for",
    "llm_verdict",
    "apply_unconfirmed_oob",
    "unconfirmed_oob_reason",
    "should_drop_on_llm",
    "is_exportable",
    "filtered_count_threshold_aware",
]
