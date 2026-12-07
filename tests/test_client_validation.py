"""Client-side-validation check: no FPs on login-like forms, real bypass detected."""
from __future__ import annotations

import asyncio

from core.models import Finding
from dast.checks.javascript_checks import ClientValidationCheck


class FakeResponse:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    async def text(self):
        return self._body


class FakeRequest:
    def __init__(self, post_body, post_headers=None):
        self.post_body = post_body
        self.post_headers = post_headers or {}

    async def get(self, url, **kwargs):
        return FakeResponse(200, "<form><input name='email' type='email' required></form>")

    async def post(self, url, **kwargs):
        return FakeResponse(200, self.post_body, self.post_headers)


class FakeContext:
    def __init__(self, post_body, post_headers=None):
        self.request = FakeRequest(post_body, post_headers)


class FakePage:
    def __init__(self, forms):
        self.forms = forms

    async def evaluate(self, script):
        return self.forms


def _run(forms, post_body, post_headers=None, context=None):
    return asyncio.run(
        ClientValidationCheck(None).run(
            FakePage(forms), context or FakeContext(post_body, post_headers),
            "https://example.com/form", "example.com",
        )
    )


def test_no_false_positive_on_rejected_login():
    forms = [{
        "action": "/login", "method": "POST", "onsubmit": "",
        "fields": [{"name": "username", "type": "text", "required": False},
                   {"name": "password", "type": "password", "required": False}],
    }]
    # No real validator => form is ignored entirely.
    assert _run(forms, "<h1>Login</h1>") == []

    forms[0]["fields"][0]["required"] = True
    # Server rejects the submission => no finding.
    assert _run(forms, "Username and password do not match") == []


def test_real_validation_bypass_detected():
    forms = [{
        "action": "/register", "method": "POST", "onsubmit": "",
        "fields": [{"name": "email", "type": "email", "required": True,
                    "pattern": "", "minLength": ""}],
    }]
    findings = _run(forms, "<h1>Successfully registered</h1>")
    assert len(findings) == 1
    assert findings[0].rule_id == "DAST:CLIENT-VALIDATION-BYPASS"
    assert "successfully" in findings[0].evidence.lower()


def test_failed_baseline_is_not_a_finding():
    class FailingRequest(FakeRequest):
        async def get(self, url, **kwargs):
            raise RuntimeError("baseline fetch failed")

    ctx = FakeContext("<h1>Successfully registered</h1>")
    ctx.request = FailingRequest(ctx.request.post_body)
    forms = [{
        "action": "/register", "method": "POST", "onsubmit": "",
        "fields": [{"name": "email", "type": "email", "required": True,
                    "pattern": "", "minLength": ""}],
    }]
    assert _run(forms, ctx.request.post_body, context=ctx) == []


def test_baseline_is_fetched_from_form_action():
    seen = []

    class RecordingRequest(FakeRequest):
        async def get(self, url, **kwargs):
            seen.append(url)
            return await super().get(url, **kwargs)

    ctx = FakeContext("<h1>Successfully registered</h1>")
    ctx.request = RecordingRequest(ctx.request.post_body)
    forms = [{
        "action": "/register", "method": "POST", "onsubmit": "",
        "fields": [{"name": "email", "type": "email", "required": True,
                    "pattern": "", "minLength": ""}],
    }]
    _run(forms, ctx.request.post_body, context=ctx)
    assert seen and seen[0] == "https://example.com/register", seen


def test_plain_200_without_success_signal_is_not_a_finding():
    forms = [{
        "action": "/register", "method": "POST", "onsubmit": "",
        "fields": [{"name": "email", "type": "email", "required": True,
                    "pattern": "", "minLength": ""}],
    }]
    assert _run(forms, "<form><input name='email'></form>") == []
