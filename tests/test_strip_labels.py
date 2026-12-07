"""Verify section-label stripping handles every observed LLM quirk."""
from shared.text_utils import strip_section_labels as _strip_section_labels


def test_evidence_no_separator():
    assert (
        _strip_section_labels("EvidenceXSS confirmed via DOM execution")
        == "XSS confirmed via DOM execution"
    )


def test_evidence_with_space():
    assert (
        _strip_section_labels("Evidence  XSS confirmed via DOM execution")
        == "XSS confirmed via DOM execution"
    )


def test_remediation_no_separator():
    assert (
        _strip_section_labels("RemediationImplement output encoding")
        == "Implement output encoding"
    )


def test_remediation_with_colon():
    assert (
        _strip_section_labels("Remediation: Implement output encoding")
        == "Implement output encoding"
    )


def test_exploitation_steps_with_number():
    assert (
        _strip_section_labels("Exploitation Steps1. Submit payload")
        == "Submit payload"
    )


def test_nested_labels_collapse():
    assert (
        _strip_section_labels("Remediation: Fix: Apply patch")
        == "Apply patch"
    )


def test_empty_safe():
    assert _strip_section_labels("") == ""
    assert _strip_section_labels(None) == ""


def test_clean_text_untouched():
    text = "Implement output encoding for user input."
    assert _strip_section_labels(text) == text