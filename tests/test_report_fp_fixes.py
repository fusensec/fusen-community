"""False positives seen in the app.example.com report."""
from __future__ import annotations

from dast.checks.api_version_checks import _looks_blocked as api_blocked
from dast.checks.path_bypass_checks import _looks_blocked as path_blocked


WAF_PAGE = (
    '<html><head><title>Request Rejected</title></head>'
    '<body>The requested URL was rejected. Please consult with your '
    'administrator.</body></html>'
)
SPA_SHELL = '<!doctype html><html lang="en"><head><meta charset="utf-8"/>' + ('x' * 3300) + '</html>'


def test_waf_rejection_page_is_blocked():
    assert api_blocked(WAF_PAGE) is True
    assert path_blocked(WAF_PAGE) is True


def test_spa_shell_is_not_a_real_api_body():
    # The API-version check now rejects HTML content types/SPA shells;
    # confirm the SPA body is not mistaken for an API response by the
    # blocked-page helper (the content-type gate does the real work).
    assert api_blocked(SPA_SHELL) is False


def test_spa_shell_marker_detection():
    # The check now gates on content-type/HTML prefix; confirm the shell
    # still looks like a normal page to the generic helpers (the gate in
    # path_bypass_checks.run does the real filtering).
    assert path_blocked(SPA_SHELL) is False


def test_normal_api_json_is_not_blocked():
    assert api_blocked('{"users": [{"id": 1}]}') is False
    assert path_blocked('{"ok": true}') is False
