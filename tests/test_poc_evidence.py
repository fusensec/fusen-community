"""PoC evidence must match the finding it is attached to."""
from __future__ import annotations

import asyncio
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from dast.checks import dom_xss_checks, open_redirect_checks
from dast.checks.clickjacking_checks import _is_error_document
from dast.checks.login_sqli_checks import LoginSqliCheck


# ---------------------------------------------------------------------------
# SQLi auth-bypass: error pages are not authentication
# ---------------------------------------------------------------------------
def test_sql_error_page_is_not_auth_bypass():
    baseline = {
        "submitted": "true",
        "body": "<h1>Login</h1>Invalid username or password",
        "url": "https://x.test/login.jsp",
    }
    result = {
        "submitted": "true",
        # Broad "Welcome"/"Sign Out" tokens plus a large body used to be
        # enough to call this a bypass — the old PoC showed this error.
        "body": (
            "Syntax error: Encountered \"null\" at line 1, column 60."
            + ("padding " * 800)
            + " Welcome Sign Out"
        ),
        "url": "https://x.test/error.jsp",
    }
    assert LoginSqliCheck._auth_signal(result) is None
    assert LoginSqliCheck._is_auth_bypass(baseline, result) is False


def test_generic_db_function_error_is_not_auth_bypass():
    baseline = {
        "submitted": "true",
        "body": "<h1>Login</h1>Invalid username or password Sign Off",
        "url": "https://x.test/login.jsp",
    }
    result = {
        "submitted": "true",
        "body": (
            "<h1>Online Banking Login</h1>"
            "<p>'SLEEP' is not recognized as a function or procedure.</p>"
            "<a>Sign Off</a>"
        ),
        "url": "https://x.test/login.jsp",
    }
    assert LoginSqliCheck._auth_signal(result) is None
    assert LoginSqliCheck._is_auth_bypass(baseline, result) is False


def test_sitewide_success_marker_in_baseline_is_not_a_bypass():
    baseline = {
        "submitted": "true",
        # "Sign Off" is in the site-wide nav, not an auth signal.
        "body": "<h1>Login</h1>Invalid credentials <a>Sign Off</a>",
        "url": "https://x.test/login.jsp",
    }
    result = {
        "submitted": "true",
        "body": "<h1>Login</h1><a>Sign Off</a> Account Summary",
        "url": "https://x.test/login.jsp",
    }
    assert LoginSqliCheck._auth_signal(result) == "Sign Off"
    assert LoginSqliCheck._is_auth_bypass(baseline, result) is False


def test_real_auth_bypass_is_detected():
    baseline = {
        "submitted": "true",
        "body": "<h1>Login</h1>Login failed. Invalid credentials.",
        "url": "https://x.test/login.jsp",
    }
    result = {
        "submitted": "true",
        "body": "<h1>Welcome back</h1><a>Sign Out</a> Account Summary",
        "url": "https://x.test/home.jsp",
    }
    assert LoginSqliCheck._auth_signal(result)
    assert LoginSqliCheck._is_auth_bypass(baseline, result) is True


def test_baseline_already_authenticated_is_not_a_bypass():
    baseline = {
        "submitted": "true",
        "body": "Welcome back, Sign Out, My Account",
        "url": "https://x.test/home.jsp",
    }
    result = {
        "submitted": "true",
        "body": "Welcome back, Sign Out",
        "url": "https://x.test/home.jsp",
    }
    assert LoginSqliCheck._is_auth_bypass(baseline, result) is False


# ---------------------------------------------------------------------------
# Clickjacking: error documents are not framed pages
# ---------------------------------------------------------------------------
def test_clickjacking_error_document_rejected():
    assert _is_error_document("An Error Has Occurred", "Page could not be found.")
    assert _is_error_document("", "HTTP 404 - Not Found")
    assert not _is_error_document(
        "Altoro Mutual", "Online Banking Login Deposit Product Checking",
    )


# ---------------------------------------------------------------------------
# Open redirect: screenshot the landing URL, not the restored crawler page
# ---------------------------------------------------------------------------
class _RedirectPage:
    def __init__(self):
        self._url = "https://target.test/disclaimer.htm?url=keep"

    @property
    def url(self):
        return self._url

    async def goto(self, url, **kwargs):
        target = parse_qs(urlparse(url).query).get("url", [""])[0]
        self._url = target.rstrip("/") + "/landing" if target else url

    async def wait_for_url(self, predicate, **kwargs):
        if not predicate(self._url):
            raise TimeoutError()


def test_open_redirect_poc_captured_at_landing_url(monkeypatch):
    captured = []

    async def fake_capture(page, config, payload=None, label=None):
        captured.append((page.url, payload, label))
        return "POC-B64"

    monkeypatch.setattr(
        open_redirect_checks, "capture_poc_if_enabled", fake_capture,
    )
    page = _RedirectPage()
    findings = asyncio.run(open_redirect_checks.OpenRedirectCheck(None).run(
        page, None,
        "https://target.test/disclaimer.htm?url=https://target.test/keep",
        "target.test",
    ))

    assert findings and findings[0].poc_screenshot == "POC-B64"
    assert captured, "no PoC was captured"
    assert "static-cdn-" in captured[0][0], captured[0][0]
    assert "target.test/disclaimer" not in captured[0][0], captured[0][0]


class _StayingPage:
    """Browser never leaves the original host (the old false positive)."""

    def __init__(self, url):
        self._url = url

    @property
    def url(self):
        return self._url

    async def goto(self, url, **kwargs):
        self._url = url

    async def wait_for_url(self, predicate, **kwargs):
        raise TimeoutError()


def test_host_in_query_string_is_not_an_open_redirect(monkeypatch):
    async def fake_capture(page, config, payload=None, label=None):
        return "POC-B64"

    monkeypatch.setattr(
        open_redirect_checks, "capture_poc_if_enabled", fake_capture,
    )
    original = (
        "https://target.test/disclaimer.htm?url="
        "https%3A%2F%2Ftarget.test%2Fkeep"
    )
    findings = asyncio.run(open_redirect_checks.OpenRedirectCheck(None).run(
        _StayingPage(original), None, original, "target.test",
    ))
    assert findings == []


# ---------------------------------------------------------------------------
# DOM XSS: screenshot the probe URL with the reflected marker
# ---------------------------------------------------------------------------
class _DomResponse:
    async def text(self):
        return (
            "<html><body><div id='d'></div>"
            "<script>var x = location.hash; "
            "document.write(x);</script>"
            "</body></html>"
        )


class _DomRequest:
    async def get(self, url, **kwargs):
        return _DomResponse()


class _DomContext:
    request = _DomRequest()


class _DomPage:
    def __init__(self):
        self._url = "https://target.test/page"

    @property
    def url(self):
        return self._url

    async def goto(self, url, **kwargs):
        self._url = url

    async def content(self):
        parsed = urlparse(self._url)
        frag = unquote(parsed.fragment)
        if "FUSEN_DOM_" in frag:
            return f"<html><body><div id='d'>{frag}</div></body></html>"
        value = parse_qs(parsed.query).get("q", [""])[0]
        if value:
            return f"<html><body><div id='d'>{unquote(value)}</div></body></html>"
        return "<html></html>"


def test_dom_xss_poc_captured_at_probe_url(monkeypatch):
    captured = []

    async def fake_capture(page, config, payload=None, label=None):
        captured.append((page.url, payload, label))
        return "POC-B64"

    monkeypatch.setattr(dom_xss_checks, "capture_poc_if_enabled", fake_capture)
    page = _DomPage()
    findings = asyncio.run(dom_xss_checks.DomXssCheck(None).run(
        page, _DomContext(), "https://target.test/page", "target.test",
    ))

    assert findings and findings[0].poc_screenshot == "POC-B64"
    assert captured, "no PoC was captured"
    assert "FUSEN_DOM_" in captured[0][0], captured[0][0]
