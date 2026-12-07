"""Generic false-positive fixes found on a real (non-demo) target."""
from __future__ import annotations

import asyncio

from dast.checks.captcha_checks import _accepted
from dast.checks.response_data_checks import _looks_like_code_identifier
from dast.checks.session_fixation_checks import _honored


# --- session fixation -------------------------------------------------------
class _CookieContext:
    def __init__(self, cookies=None):
        self._cookies = cookies or []

    async def cookies(self, url):
        return self._cookies


def test_reflection_plus_nav_link_is_not_session_fixation():
    value = "fusenfix0123456789"
    body = f"<html><a href='?PHPSESSID={value}'>x</a> Sign Out Profile</html>"
    result = asyncio.run(_honored(
        _CookieContext(), "https://x.test/", value, body, "",
    ))
    assert result is None


def test_set_cookie_echo_is_session_fixation():
    value = "fusenfix0123456789"
    result = asyncio.run(_honored(
        _CookieContext(), "https://x.test/", value,
        "<html>ok</html>", f"PHPSESSID={value}; Path=/",
    ))
    assert result is not None


# --- CAPTCHA ---------------------------------------------------------------
def test_form_rerender_is_not_captcha_bypass():
    form = "<html><form><input name='captcha'></form></html>"
    assert _accepted(200, form, form) is None


def test_success_marker_in_script_is_not_captcha_bypass():
    form = "<html><form><input name='captcha'></form></html>"
    result = form + "<script>ajax.success = function () {}</script>"
    assert _accepted(200, result, form) is None


def test_real_success_signal_is_captcha_bypass():
    form = "<html><form><input name='captcha'></form></html>"
    result = "<html><h1>Thank you, your request has been submitted.</h1></html>"
    marker = _accepted(200, result, form)
    assert marker is not None
    assert "submitted" in marker or "thank you" in marker


def test_no_baseline_is_not_captcha_bypass():
    result = "<html><h1>Thank you</h1></html>"
    assert _accepted(200, result, "") is None


# --- sensitive data --------------------------------------------------------
def test_code_identifiers_are_not_credentials():
    for value in ("passwordId(", "userPassword", "getPasswordValue", "true"):
        assert _looks_like_code_identifier(value), value


def test_real_secret_is_not_rejected_as_identifier():
    assert not _looks_like_code_identifier("S3cr3t!Abcd1234")
