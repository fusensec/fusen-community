"""INFO findings must not show a misleading CVSS estimate in reports."""
from core.models import Finding
from shared.severity import cvss_display


def test_info_finding_has_no_cvss():
    f = Finding(severity="INFO", cwe=["CWE-327"])
    assert cvss_display(f) == "-"


def test_info_finding_with_explicit_score_has_no_cvss():
    f = Finding(severity="INFO", cwe=["CWE-327"], cvss_score=7.5)
    assert cvss_display(f) == "-"


def test_non_info_finding_keeps_cvss():
    f = Finding(severity="HIGH", cwe=["CWE-89"])
    assert cvss_display(f) != "-"
