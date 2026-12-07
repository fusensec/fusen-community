"""Verify the DAST confirmer matches expected fixtures."""
from config.settings import DastConfig
from dast.injectors.confirmer import FindingConfirmer


def _confirmer() -> FindingConfirmer:
    return FindingConfirmer(DastConfig())


def test_sqli_error_detected():
    c = _confirmer()
    result = c.confirm(
        "sqli", "' OR '1'='1",
        "You have an error in your SQL syntax near ...",
        "Welcome to the site",
        100, 100,
    )
    assert result.confirmed
    assert result.confidence >= 90


def test_xss_reflection_only_not_confirmed():
    c = _confirmer()
    result = c.confirm(
        "xss", "<script>alert(1)</script>",
        "page with &lt;script&gt;alert(1)&lt;/script&gt;",
        "clean page",
        100, 100,
        xss_triggered=False,
    )
    assert not result.confirmed


def test_xss_dom_triggered_confirmed():
    c = _confirmer()
    result = c.confirm(
        "xss", "<script>alert(1)</script>",
        "reflected", "clean", 100, 100, xss_triggered=True,
    )
    assert result.confirmed
    assert result.evidence_type == "visual"


def test_lfi_passwd():
    c = _confirmer()
    result = c.confirm(
        "lfi", "../../etc/passwd",
        "root:x:0:0:root:/root:/bin/bash",
        "clean page",
        100, 100,
    )
    assert result.confirmed
    assert "passwd" in result.evidence.lower()