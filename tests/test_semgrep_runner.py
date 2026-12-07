"""Fixture-based test for SARIF parsing."""
from sast.runners.semgrep_runner import (
    _normalize_severity, _extract_cwe, _extract_owasp,
)


def test_severity_numeric_score():
    assert _normalize_severity("9.5") == "CRITICAL"
    assert _normalize_severity("7.0") == "HIGH"
    assert _normalize_severity("5.0") == "MEDIUM"


def test_severity_string():
    assert _normalize_severity("ERROR") == "HIGH"
    assert _normalize_severity("WARNING") == "MEDIUM"
    assert _normalize_severity("NOTE") == "LOW"


def test_cwe_extraction():
    props = {"cwe": ["CWE-89: SQL Injection", "CWE-79"]}
    assert "CWE-89" in _extract_cwe(props)
    assert "CWE-79" in _extract_cwe(props)


def test_owasp_extraction():
    props = {"owasp": ["A03:2021 - Injection"]}
    assert "A03:2021" in _extract_owasp(props)