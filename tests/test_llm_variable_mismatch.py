"""Verify the variable-mismatch guard in LLMAnalyzer.

Reproduces the production case from the vulnweb admindash.php:218
finding: evidence line uses `$plugin`, LLM said `$target`.
"""
from typing import Any, Dict

from core.models import Finding
from sast.analyzers.llm_analyzer import LLMAnalyzer


class _StubClient:
    """Minimal client stub. None of these tests touch the network."""

    available = False

    def model_for(self, purpose: str) -> str:
        return "stub-model"

    def health_check(self):
        return False, "stub"

    def generate(self, *a, **k):
        return None

    def enrich_sast(self, **kw):
        return None


def _analyzer() -> LLMAnalyzer:
    return LLMAnalyzer(client=_StubClient(), cache_dir=None)


# ====================================================================
# _extract_php_vars
# ====================================================================
def test_extract_php_vars_basic():
    got = LLMAnalyzer._extract_php_vars(
        "echo $user . $pass;"
    )
    assert got == {"$user", "$pass"}


def test_extract_php_vars_superglobal_key():
    """`$_GET['target']` yields both $_GET and $target."""
    got = LLMAnalyzer._extract_php_vars(
        "file_get_contents($_GET['target'])"
    )
    assert "$_GET" in got
    assert "$target" in got


def test_extract_php_vars_empty():
    assert LLMAnalyzer._extract_php_vars("") == set()
    assert LLMAnalyzer._extract_php_vars(None) == set()
    assert LLMAnalyzer._extract_php_vars("no variables here") == set()


# ====================================================================
# _variable_mismatch — the core check
# ====================================================================
def _finding(evidence: str) -> Finding:
    return Finding(
        source="SAST",
        rule_id="php.lang.security.injection.echoed-request",
        file_path="admindash.php",
        start_line=218,
        severity="HIGH",
        cwe=["CWE-79"],
        evidence=evidence,
        code_snippet=evidence,
    )


def test_mismatch_detected():
    """The production case: evidence $plugin, LLM says $target."""
    f = _finding(
        'echo "...Loading plugin: <code>$plugin.php</code>..."'
    )
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": (
            "The $target variable is user-controlled and echoed."
        ),
        "mitigation": "Encode $target with htmlspecialchars()",
    }
    assert _analyzer()._variable_mismatch(f, data) is True


def test_match_no_mismatch():
    f = _finding('echo "<code>$plugin.php</code>"')
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "The $plugin variable is echoed.",
        "mitigation": "Encode $plugin with htmlspecialchars()",
    }
    assert _analyzer()._variable_mismatch(f, data) is False


def test_no_vars_in_evidence_skips_check():
    """Non-PHP evidence (no $var) skips the check entirely."""
    f = _finding("response.getWriter().write(param);")
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "The $anything variable is echoed.",
        "mitigation": "Fix $anything",
    }
    assert _analyzer()._variable_mismatch(f, data) is False


def test_no_vars_in_llm_skips_check():
    """LLM prose with no $var → skip check."""
    f = _finding('echo "$plugin"')
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "A variable is echoed.",
        "mitigation": "Encode the variable.",
    }
    assert _analyzer()._variable_mismatch(f, data) is False


def test_partial_overlap_no_mismatch():
    """If evidence has $user and $pass and LLM names both, no mismatch."""
    f = _finding("$sql = '...$user...$pass'")
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": (
            "$user and $pass are concatenated into SQL."
        ),
        "mitigation": "Parameterize $user and $pass.",
    }
    assert _analyzer()._variable_mismatch(f, data) is False


def test_superglobal_evidence_matches_key_reference():
    """Evidence has $_GET['target']; LLM says $target → match."""
    f = _finding("file_get_contents($_GET['target'])")
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "$target reaches file_get_contents.",
        "mitigation": "Validate $target",
    }
    assert _analyzer()._variable_mismatch(f, data) is False


# ====================================================================
# _downgrade_variable_mismatch
# ====================================================================
def test_downgrade_forces_uncertain():
    f = _finding('echo "$plugin"')
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "fp_probability": 10,
        "specific_description": "The $target variable is echoed.",
        "mitigation": "Encode $target",
        "reasoning": "Original reasoning here.",
    }
    out = _analyzer()._downgrade_variable_mismatch(f, data)
    assert out["verdict"] == "UNCERTAIN"
    assert out["confidence"] == "LOW"
    assert out["fp_probability"] == 50
    assert "Manual review required" in out["reasoning"]
    assert "$plugin" in out["reasoning"]  # evidence vars shown
    # Original prose preserved
    assert "The $target variable is echoed" in (
        out["specific_description"]
    )


def test_downgrade_does_not_mutate_input():
    f = _finding('echo "$plugin"')
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "$target",
        "mitigation": "$target",
        "reasoning": "",
    }
    _analyzer()._downgrade_variable_mismatch(f, data)
    # Caller's dict must remain unchanged
    assert data["verdict"] == "TRUE_POSITIVE"
    assert data["confidence"] == "HIGH"


def test_downgrade_appends_note_to_empty_reasoning():
    f = _finding('echo "$plugin"')
    data = {
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "specific_description": "$target",
        "mitigation": "$target",
    }
    out = _analyzer()._downgrade_variable_mismatch(f, data)
    assert "Manual review required" in out["reasoning"]