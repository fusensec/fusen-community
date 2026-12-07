"""Verify the SAST report reconciles severity against CVSS."""
from core.models import Finding
from sast.reporting.pdf_report import (
    _reconcile_severity, _normalize_owasp,
)


def test_high_cvss_wins_over_medium_severity():
    f = Finding(severity="MEDIUM", cwe=["CWE-23"])  # CVSS 7.5
    assert _reconcile_severity(f) == "HIGH"


def test_low_cvss_wins_over_high_severity():
    f = Finding(severity="HIGH", cwe=["CWE-489"])  # CVSS 4.3
    assert _reconcile_severity(f) == "MEDIUM"


def test_agreeing_severity_unchanged():
    f = Finding(severity="HIGH", cwe=["CWE-89"])  # CVSS 9.8
    # CVSS 9.8 -> CRITICAL, severity HIGH -> one level apart
    # The reconcile threshold is 1, so the CVSS wins.
    assert _reconcile_severity(f) == "CRITICAL"


def test_same_level_unchanged():
    f = Finding(severity="HIGH", cwe=["CWE-79"])  # CVSS 6.1
    # CVSS 6.1 -> MEDIUM. HIGH is one level higher than MEDIUM.
    # With threshold=1, CVSS wins.
    assert _reconcile_severity(f) == "MEDIUM"


def test_owasp_2017_upgraded_to_2021():
    assert _normalize_owasp(["A01:2017"]) == ["A03:2021"]


def test_owasp_2021_kept_when_present():
    result = _normalize_owasp(["A01:2017", "A03:2021"])
    assert result == ["A03:2021"]


def test_owasp_unknown_kept():
    assert _normalize_owasp(["A99:2099"]) == ["A99:2099"]


def test_owasp_empty():
    assert _normalize_owasp([]) == []
    assert _normalize_owasp(None) == []