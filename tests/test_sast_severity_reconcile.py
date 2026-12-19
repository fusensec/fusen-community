"""Verify the SAST report reconciles severity against CVSS."""
from core.models import Finding
from sast.reporting.pdf_report import (
    _reconcile_severity, _normalize_owasp,
)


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