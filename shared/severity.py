"""Severity normalization and CVSS-based reconciliation.

SAST emits "CRITICAL"; DAST emits "Critical". Both collapse to the
same enum here.

The reconciliation step is used by the worker *before* persisting a
finding, so the dashboard, JSON export, and PDF all see the same
value. Historically the PDF did this at render time, which made the
dashboard disagree with the report.

Severity lock
-------------
Some checks (header_checks, cookie_checks) hardcode a deliberate
severity. For those, ``Finding.severity_locked`` is True and
``reconcile_severity`` returns the finding's declared severity
without consulting the CVSS table. This keeps the header check's
explicit HIGH for missing CSP from being downgraded to MEDIUM by
the CWE-693 → CVSS 5.3 mapping.

Reconciliation default
----------------------
``reconcile_severity`` now follows the shared result policy (honest by
default): a declared severity is never lowered. CVSS may only *raise*
it, and never for ``severity_locked`` findings. The historical two-way
CVSS reconciliation is retained behind the explicit ``conservative``
policy.
"""
from __future__ import annotations

from typing import Any

from core.enums import Severity
from core.models import Finding
from shared.verdict_policy import is_honest, severity_for


_SEVERITY_ORDER = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFO.value: 4,
    Severity.UNKNOWN.value: 5,
}

_SEVERITY_RANK = {
    Severity.CRITICAL.value: 4,
    Severity.HIGH.value: 3,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 1,
    Severity.INFO.value: 0,
    Severity.UNKNOWN.value: -1,
}


def normalize_severity(value: object) -> str:
    return Severity.from_any(value).value


def severity_sort_key(sev: object) -> int:
    return _SEVERITY_ORDER.get(normalize_severity(sev), 5)


def meets_or_exceeds(finding_severity: object, threshold: str) -> bool:
    sev = normalize_severity(finding_severity)
    thr = normalize_severity(threshold)

    sev_rank = _SEVERITY_RANK.get(sev, -1)
    thr_rank = _SEVERITY_RANK.get(thr, 99)

    if sev_rank < 0:
        return False
    return sev_rank >= thr_rank


# ====================================================================
# CVSS resolution
# ====================================================================
_CVSS_BY_CWE = {
    "CWE-22": "7.5", "CWE-23": "7.5", "CWE-77": "9.8",
    "CWE-78": "9.8", "CWE-79": "7.5", "CWE-89": "9.8",
    "CWE-90": "9.8", "CWE-94": "9.8", "CWE-95": "9.8",
    "CWE-98": "9.8", "CWE-200": "5.3", "CWE-269": "8.8",
    "CWE-287": "9.8", "CWE-306": "9.8", "CWE-319": "5.3",
    "CWE-326": "7.5", "CWE-327": "7.5", "CWE-352": "8.8",
    "CWE-434": "9.8", "CWE-489": "4.3", "CWE-502": "9.8",
    "CWE-522": "8.1", "CWE-530": "7.5", "CWE-548": "5.3",
    "CWE-611": "9.1", "CWE-614": "5.3", "CWE-643": "5.5",
    "CWE-693": "5.3", "CWE-732": "7.8", "CWE-798": "9.8",
    "CWE-918": "8.6", "CWE-1004": "5.3", "CWE-1021": "5.3",
    "CWE-1104": "5.5", "CWE-1275": "4.3", "CWE-1333": "5.5",
}

_SEVERITY_TO_CVSS = {
    "CRITICAL": "9.8",
    "HIGH": "7.5",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "0.0",
    "UNKNOWN": "-",
}

_RECONCILE_THRESHOLD = 1


def cvss_for(f: Finding) -> str:
    """Return a CVSS string for the finding. Rule-specific lookup
    wins, then CWE, then a severity default.

    Values returned from the CWE table are *estimates* — they describe
    the worst case for the weakness class, not this particular finding.
    Use :func:`cvss_is_estimated` to distinguish them before publishing
    a score or using it to change a severity.
    """
    score = getattr(f, "cvss_score", None)
    if score is not None:
        try:
            return f"{float(score):.1f}"
        except (TypeError, ValueError):
            pass
    for cwe in (f.cwe or []):
        if cwe in _CVSS_BY_CWE:
            return _CVSS_BY_CWE[cwe]
    return _SEVERITY_TO_CVSS.get(
        (f.severity or "UNKNOWN").upper(), "-",
    )


def cvss_is_estimated(f: Finding) -> bool:
    """True when the score was inferred from the CWE class or the
    declared severity rather than set explicitly by the detector.

    Estimated scores must never change a finding's severity: the
    CWE-200 → 5.3 mapping would otherwise silently promote every INFO
    "server version" or "robots.txt" observation to MEDIUM.
    """
    score = getattr(f, "cvss_score", None)
    if score is None:
        return True
    try:
        float(score)
    except (TypeError, ValueError):
        return True
    return False


def cvss_display(f: Finding) -> str:
    """Human-readable CVSS value for reports.

    Explicit scores are shown verbatim. Inferred scores are marked
    ``(est.)`` so a reader does not mistake a CWE worst-case for the
    measured risk of this finding.
    """
    # INFO findings are inventory/observations, not exploitable
    # weaknesses. A CWE-derived estimate (e.g. CWE-327 -> 7.5) next to
    # an INFO badge is contradictory in a client report, so show no
    # score at all for them.
    if (f.severity or "").upper() == "INFO":
        return "-"
    value = cvss_for(f)
    if value == "-":
        return "-"
    return f"{value} (est.)" if cvss_is_estimated(f) else value


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def reconcile_severity(f: Finding, *, settings: Any | None = None) -> str:
    """Return the severity the finding should be published with.

    Honest mode (the default): the declared severity is preserved and
    a CVSS-derived severity may only *raise* it. Findings with
    ``severity_locked`` set are returned verbatim — no downgrade and
    no upgrade. Conservative mode keeps the historical two-way CVSS
    reconciliation, gated by ``_RECONCILE_THRESHOLD``.
    """
    sev = (f.severity or "UNKNOWN").upper()
    locked = bool(getattr(f, "severity_locked", False))

    # Route through the shared policy so honest mode never lowers a
    # declared severity because of confidence/evidence heuristics.
    base_sev = normalize_severity(severity_for(
        sev,
        evidence_type=(getattr(f, "evidence_type", "") or "static"),
        confidence_score=getattr(f, "confidence_score", None),
        oob_confirmed=(
            (getattr(f, "oob_poll_status", "") or "").lower() == "confirmed"
            or bool(getattr(f, "oob_interactions", None))
        ),
        settings=settings,
    ))

    # Severity lock: the check author's value is authoritative in both
    # modes, and it also suppresses CVSS-driven upgrades.
    if locked:
        return base_sev

    honest = is_honest(settings=settings)

    # Preserve the DAST visual/OOB floor (in honest mode the declared
    # severity is kept anyway, so this mainly guards conservative mode).
    if (
        (getattr(f, "source", "") or "").upper() == "DAST"
        and (getattr(f, "evidence_type", "") or "") in ("visual", "oob")
        and (getattr(f, "confidence_score", 0) or 0) >= 90
        and base_sev in ("CRITICAL", "HIGH")
    ):
        return base_sev

    cvss_str = cvss_for(f)
    try:
        score = float(cvss_str)
    except (TypeError, ValueError):
        return base_sev

    cvss_sev = _cvss_to_severity(score)
    if cvss_sev == "UNKNOWN":
        return base_sev

    base_rank = _SEVERITY_RANK.get(base_sev, 0)
    cvss_rank = _SEVERITY_RANK.get(cvss_sev, 0)

    if honest:
        # Never lower the declared severity, and never *raise* it on an
        # inferred score. A CVSS value looked up from the CWE class (or
        # from the declared severity itself) is a class-level worst case,
        # not evidence about this finding. It used to promote INFO
        # observations like robots.txt (CWE-200 → 5.3) to MEDIUM.
        if cvss_is_estimated(f):
            return base_sev
        if (
            cvss_rank > base_rank
            and (cvss_rank - base_rank) >= _RECONCILE_THRESHOLD
        ):
            return cvss_sev
        return base_sev

    # Conservative (legacy) two-way reconciliation: CVSS may downgrade.
    if abs(base_rank - cvss_rank) >= _RECONCILE_THRESHOLD:
        return cvss_sev
    return base_sev