"""Every check finding gets a PoC screenshot automatically."""
from __future__ import annotations

import asyncio
import base64
from typing import List

from core.models import Finding
from dast.checks.base_check import BaseCheck


_PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 4000).decode()


class FakePage:
    async def wait_for_load_state(self, *a, **kw):
        return None

    async def evaluate(self, *a, **kw):
        return None

    async def screenshot(self, **kw):
        return b"\x89PNG\r\n\x1a\n" + b"\x00" * 4000


class DummyCheck(BaseCheck):
    name = "dummy"

    async def run(self, page, context, url, target_host) -> List[Finding]:
        return [Finding(
            rule_id="DUMMY:test",
            severity="MEDIUM",
            url=url,
            payload="PAYLOAD_MARKER_123456",
            evidence="reflected PAYLOAD_MARKER_123456",
            evidence_type="visual",
        )]


class PreCapturedCheck(BaseCheck):
    name = "pre"

    async def run(self, page, context, url, target_host) -> List[Finding]:
        return [Finding(
            rule_id="PRE:test",
            severity="MEDIUM",
            url=url,
            poc_screenshot="already-there",
        )]


def test_wrapper_attaches_poc():
    cfg = type("Cfg", (), {"capture_poc_screenshots": True})()
    findings = asyncio.run(
        DummyCheck(cfg).run(FakePage(), None, "https://example.com", "example.com")
    )
    assert findings[0].poc_screenshot == _PNG


def test_evidence_excerpt_is_long_enough_for_markers(monkeypatch):
    """The PoC banner must not cut off the decisive evidence text."""
    captured = {}

    async def fake_capture(page, config, payload=None, label=None):
        captured["payload"] = payload
        return "POC"

    import dast.browser.poc_capture as pc
    monkeypatch.setattr(pc, "capture_poc_if_enabled", fake_capture)

    marker = "FUSENLLM_" + "a" * 24
    evidence = "Header text " + ("filler " * 60) + f"Marker echoed: {marker}"

    class LongEvidenceCheck(BaseCheck):
        name = "long-evidence"

        async def run(self, page, context, url, target_host):
            return [Finding(
                rule_id="DAST:LLM01-PROMPT-INJECTION",
                severity="HIGH", url=url, evidence=evidence,
                evidence_type="visual",
            )]

    findings = asyncio.run(LongEvidenceCheck(type("C", (), {
        "capture_poc_screenshots": True,
    })()).run(FakePage(), None, "https://x.test/", "x.test"))
    assert findings[0].poc_screenshot == "POC"
    assert marker in captured["payload"], captured["payload"]


def test_wrapper_preserves_existing_poc():
    cfg = type("Cfg", (), {"capture_poc_screenshots": True})()
    findings = asyncio.run(
        PreCapturedCheck(cfg).run(FakePage(), None, "https://example.com", "example.com")
    )
    assert findings[0].poc_screenshot == "already-there"


def test_xss_poc_recreates_alert_box():
    import json
    from dast.injectors.dynamic_tester import DynamicTester

    class EvalPage(FakePage):
        def __init__(self):
            self.calls = []

        async def evaluate(self, script, arg=None):
            self.calls.append((script, arg))
            return None

    cfg = type("Cfg", (), {"capture_poc_screenshots": True})()
    page = EvalPage()
    tester = DynamicTester(cfg, None)
    tester._capture_poc_result = asyncio.run(
        tester._capture_poc(page, dialog_message="XSS_MARKER_123"),
    )
    assert len(page.calls) == 2
    assert "alert" in page.calls[0][0]
    assert "XSS_MARKER_123" in json.loads(page.calls[0][1])["message"]
    assert "remove" in page.calls[1][0]


def test_flag_off_disables_capture():
    cfg = type("Cfg", (), {"capture_poc_screenshots": False})()
    findings = asyncio.run(
        DummyCheck(cfg).run(FakePage(), None, "https://example.com", "example.com")
    )
    assert findings[0].poc_screenshot is None


def test_static_finding_gets_no_poc(monkeypatch):
    """Header/PQC findings must not carry a misleading screenshot."""
    from dast.checks.base_check import BaseCheck
    from core.models import Finding
    import dast.browser.poc_capture as pc

    captured = []

    async def fake_capture(page, config, payload=None, label=None):
        captured.append(label)
        return "POC"

    monkeypatch.setattr(pc, "capture_poc_if_enabled", fake_capture)

    class StaticCheck(BaseCheck):
        name = "static"

        async def run(self, page, context, url, target_host):
            return [Finding(
                rule_id="DAST:PQC-TLS-KEX", severity="INFO", url=url,
                evidence="cipher: AES_256_GCM", evidence_type="static",
            )]

    findings = asyncio.run(StaticCheck(type("C", (), {
        "capture_poc_screenshots": True,
    })()).run(FakePage(), None, "https://x.test/", "x.test"))
    assert findings[0].poc_screenshot is None
    assert captured == [], "no capture should be attempted for STATIC findings"
