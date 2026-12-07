"""Verify the patch validator catches PHP-specific hallucinations."""
from shared.patch_validator import validate_patch


def test_misspelled_superglobal_rejected():
    ok, reason = validate_patch(
        "if (isset(S_GET['target'])) { $target = S_GET['target']; }",
        language_hint="php",
    )
    assert not ok
    assert "superglobal" in reason.lower()


def test_misspelled_preg_match_rejected():
    ok, reason = validate_patch(
        "if (prep_match('/^[a-z]+$/', $x)) { echo 'ok'; }",
        language_hint="php",
    )
    assert not ok
    assert "preg_match" in reason.lower() or "prep" in reason.lower()


def test_include_missing_dot_rejected():
    ok, reason = validate_patch(
        "include($target . 'php');",
        language_hint="php",
    )
    assert not ok


def test_missing_dollar_rejected():
    ok, reason = validate_patch(
        'sql = "SELECT * FROM users";',
        language_hint="php",
    )
    assert not ok


def test_valid_php_patch_accepted():
    patch = (
        "<?php\n"
        "$stmt = $conn->prepare("
        "\"SELECT * FROM users WHERE username = ?\");\n"
        "$stmt->bind_param('s', $user);\n"
        "$stmt->execute();\n"
    )
    ok, reason = validate_patch(patch, language_hint="php")
    assert ok, f"expected valid, got: {reason}"


def test_valid_php_include_accepted():
    ok, reason = validate_patch(
        "include($target . '.php');",
        language_hint="php",
    )
    assert ok, f"expected valid, got: {reason}"


def test_php_detected_from_content():
    """Validator should detect PHP even without a hint."""
    ok, _ = validate_patch(
        "if (isset(S_GET['x'])) { echo $_GET['x']; }",
    )
    assert not ok