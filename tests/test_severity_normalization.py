"""Verify SAST and DAST severities collapse to the same enum."""
from shared.severity import normalize_severity, severity_sort_key


def test_case_insensitive():
    assert normalize_severity("CRITICAL") == "CRITICAL"
    assert normalize_severity("Critical") == "CRITICAL"
    assert normalize_severity("critical") == "CRITICAL"


def test_unknown_fallback():
    assert normalize_severity(None) == "UNKNOWN"
    assert normalize_severity("bogus") == "UNKNOWN"


def test_sort_order():
    assert severity_sort_key("CRITICAL") < severity_sort_key("HIGH")
    assert severity_sort_key("HIGH") < severity_sort_key("LOW")