"""Prototype pollution check.

Per-page. Only runs against JSON endpoints. Submits `__proto__`
and `constructor.prototype` payloads, then looks for a polluted
property reflected in a subsequent response, or for a TypeError
whose message mentions prototype.
"""
from __future__ import annotations

from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf


class PrototypePollutionCheck(BaseCheck):
    name = "prototype-pollution"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        try:
            resp = await context.request.get(url, timeout=8000)
            ct = (resp.headers.get("content-type") or "").lower()
        except Exception:
            return []
        if "application/json" not in ct:
            return []

        out: List[Finding] = []
        payloads = build_payload_set("prototype_pollution", waf_name=detected_waf(self.config))

        for payload in payloads[:3]:
            try:
                resp = await context.request.post(
                    url,
                    data=payload,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                    timeout=8000,
                )
                body = await resp.text()
            except Exception:
                continue

            result = self.confirmer.confirm(
                "prototype_pollution", payload, body, "", 0, 0,
            )
            if not result.confirmed:
                continue

            poc = await capture_poc_if_enabled(
                page, self.config, payload=payload,
            )
            vt = get_vuln_type("prototype_pollution")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:PROTOTYPE_POLLUTION-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="MEDIUM",
                confidence_score=result.confidence,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=result.evidence,
                evidence=f"Pollution payload accepted: {payload}",
                evidence_type=EvidenceType.VISUAL.value,
                payload=payload,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=poc,
            ))
            return out

        return out