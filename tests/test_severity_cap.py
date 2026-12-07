"""Missing-header / missing-CSRF findings are capped at MEDIUM."""
from __future__ import annotations

import asyncio

from core.models import Finding
from dast.checks.csrf_checks import CsrfCheck
from dast.scanner import _cap_missing_control_severity


def test_cap_lowers_high_severity_missing_controls():
    findings = [
        Finding(rule_id="CSRF:missing-token", severity="HIGH"),
        Finding(rule_id="HEADER:content-security-policy", severity="CRITICAL"),
    ]
    _cap_missing_control_severity(findings)
    assert all(f.severity == "MEDIUM" for f in findings)
    assert all(f.severity_locked for f in findings)


def test_cap_leaves_low_severity_headers_alone():
    finding = Finding(rule_id="HEADER:referrer-policy", severity="LOW")
    _cap_missing_control_severity([finding])
    assert finding.severity == "LOW"
    assert finding.severity_locked is True


def test_cap_ignores_other_rules():
    finding = Finding(rule_id="DAST:XSS-CONFIRMED", severity="CRITICAL")
    _cap_missing_control_severity([finding])
    assert finding.severity == "CRITICAL"
    assert finding.severity_locked is False


def test_csrf_check_emits_medium():
    class FakePage:
        async def evaluate(self, script):
            return [{
                "action": "/submit", "method": "POST",
                "hasToken": False, "inputCount": 2,
            }]

    findings = asyncio.run(
        CsrfCheck(None).run(FakePage(), None, "https://example.com/", "example.com")
    )
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].severity_locked is True
