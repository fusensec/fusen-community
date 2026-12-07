"""Verify SAST report display helpers."""
from core.models import Finding
from sast.reporting.pdf_report import (
    _cvss_for,
    _display_rule,
    _display_sev,
    _display_source,
    _display_verdict,
    _owasp_display,
)
# Cleaning helpers now live in shared.text_utils.
from shared.text_utils import (
    clean_latex as _clean_latex,
    clean_text as _clean_text,
    strip_section_labels as _strip_section_labels,
)


# ====================================================================
# Rule display
# ====================================================================
def test_display_rule_semgrep_takes_last_segment():
    assert (
        _display_rule("php.lang.security.search-active-debug")
        == "search active debug"
    )


def test_display_rule_sca_strips_prefix():
    assert _display_rule("SCA:CVE-2024-1234") == "CVE-2024-1234"


def test_display_rule_secret_strips_prefix():
    assert (
        _display_rule("SECRET:aws-access-token")
        == "aws access token"
    )


def test_display_rule_empty():
    assert _display_rule("") == "Finding"
    assert _display_rule(None) == "Finding"


# ====================================================================
# Severity / verdict / source
# ====================================================================
def test_display_sev_titlecase():
    assert _display_sev("HIGH") == "High"
    assert _display_sev(None) == "Unknown"


def test_display_verdict_titlecase():
    assert _display_verdict("TRUE_POSITIVE") == "True Positive"
    assert _display_verdict("") == "Unknown"


def test_display_source():
    assert _display_source("SAST") == "SAST"
    assert _display_source("SCA") == "SCA"
    assert _display_source("SECRET") == "SECRET"
    assert _display_source("bogus") == "FINDING"


# ====================================================================
# CVSS resolution
# ====================================================================
def test_cvss_cwe_specific():
    assert _cvss_for(Finding(cwe=["CWE-89"])) == "9.8"
    assert _cvss_for(Finding(cwe=["CWE-489"])) == "4.3"


def test_cvss_falls_back_to_severity():
    f = Finding(cwe=["CWE-9999"], severity="CRITICAL")
    assert _cvss_for(f) == "9.8"
    f = Finding(cwe=["CWE-9999"], severity="HIGH")
    assert _cvss_for(f) == "7.5"
    f = Finding(cwe=["CWE-9999"], severity="MEDIUM")
    assert _cvss_for(f) == "5.5"


def test_cvss_unknown_severity():
    f = Finding(cwe=["CWE-9999"], severity="UNKNOWN")
    assert _cvss_for(f) == "-"


# ====================================================================
# OWASP display
# ====================================================================
def test_owasp_2021():
    f = Finding(owasp=["A03:2021"])
    assert "Injection" in _owasp_display(f)


def test_owasp_2017():
    f = Finding(owasp=["A01:2017"])
    assert "Injection" in _owasp_display(f)


def test_owasp_2025():
    f = Finding(owasp=["A02:2025"])
    assert "Security Misconfiguration" in _owasp_display(f)


def test_owasp_unknown_key():
    f = Finding(owasp=["A99:2099"])
    assert _owasp_display(f) == "A99:2099"


def test_owasp_empty():
    assert _owasp_display(Finding()) == "-"


# ====================================================================
# LaTeX cleaning (base cases)
# ====================================================================
def test_clean_latex_inline_math():
    text = r"\(\) sql = 'SELECT * FROM users'"
    assert _clean_latex(text) == "sql = 'SELECT * FROM users'"


def test_clean_latex_text_command():
    text = r"\text{SELECT * FROM users}"
    assert _clean_latex(text) == "SELECT * FROM users"


def test_clean_latex_bare_backslash():
    text = r"\\(conn) -> prepare()"
    assert "conn" in _clean_latex(text)


def test_clean_latex_none():
    assert _clean_latex(None) == ""
    assert _clean_latex("") == ""


def test_clean_latex_plain_prose_unchanged():
    text = "Disable debug logging by changing the line."
    assert _clean_latex(text) == text


# ====================================================================
# LaTeX escaped punctuation
# ====================================================================
def test_clean_latex_escaped_asterisk():
    text = r"SELECT \* FROM users"
    assert _clean_latex(text) == "SELECT * FROM users"


def test_clean_latex_escaped_dollar():
    text = r"\$stmt = \$conn"
    assert _clean_latex(text) == "$stmt = $conn"


def test_clean_latex_escaped_underscore():
    text = r"bind\_param"
    assert _clean_latex(text) == "bind_param"


def test_clean_latex_escaped_hash():
    text = r"\# comment"
    assert _clean_latex(text) == "# comment"


# ====================================================================
# Markdown fence cleaning
# ====================================================================
def test_clean_latex_markdown_fence():
    fence = chr(96) * 3
    text = fence + "php\n$stmt = $conn->prepare();\n" + fence
    cleaned = _clean_latex(text)
    assert fence not in cleaned
    assert "$stmt" in cleaned


def test_clean_latex_escaped_backtick():
    text = r"\`\$stmt = \$conn\`"
    assert _clean_latex(text) == "`$stmt = $conn`"


def test_clean_latex_fence_and_latex_combined():
    fence = chr(96) * 3
    text = (
        fence + "php\n"
        + r"\(\) \text{stmt} = \$conn->prepare('SELECT \* FROM users')"
        + "\n" + fence
    )
    cleaned = _clean_latex(text)
    assert fence not in cleaned
    assert "\\(" not in cleaned
    assert "\\text" not in cleaned
    assert "stmt = $conn->prepare('SELECT * FROM users')" in cleaned


# ====================================================================
# Combined cleaning
# ====================================================================
def test_clean_text_strips_label_and_latex():
    text = r"Impact \(\) The code uses vulnerable SQL"
    cleaned = _clean_text(text)
    assert not cleaned.startswith("Impact")
    assert "\\(" not in cleaned
    assert "vulnerable SQL" in cleaned


# ====================================================================
# Regression: label stripping still works
# ====================================================================
def test_strip_section_labels_basic():
    assert (
        _strip_section_labels("Remediation: Use prepared statements")
        == "Use prepared statements"
    )