"""Verify the patch validator rejects known hallucinations."""
from shared.patch_validator import validate_patch


def test_empty_patch_valid():
    ok, _ = validate_patch("")
    assert ok


def test_html_entity_rejected():
    ok, reason = validate_patch("var x = &quot;safe&quot;;")
    assert not ok
    assert "HTML entity" in reason


def test_unbalanced_parens_rejected():
    ok, reason = validate_patch("foo(bar")
    assert not ok
    assert "paren" in reason.lower()


def test_hallucinated_method_rejected():
    ok, reason = validate_patch("x.ToolerInvariant()")
    assert not ok


def test_balanced_valid_code_accepted():
    ok, _ = validate_patch("const safe = escapeHtml(userInput);")
    assert ok