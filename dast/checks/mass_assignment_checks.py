"""Mass assignment check.

Per-page. Detects JSON API endpoints by Content-Type, POSTs a body
with privileged attributes (is_admin, role, plan) alongside a
realistic baseline field, and inspects the response for the
elevated values echoed back. Only runs on JSON endpoints.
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


class MassAssignmentCheck(BaseCheck):
    name = "mass-assignment"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        # Only meaningful on JSON endpoints.
        try:
            resp = await context.request.get(url, timeout=8000)
            ct = (resp.headers.get("content-type") or "").lower()
        except Exception:
            return []
        if "application/json" not in ct:
            return []

        out: List[Finding] = []
        payloads = build_payload_set("mass_assignment", waf_name=detected_waf(self.config))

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
                "mass_assignment", payload, body, "", 0, 0,
            )
            if not result.confirmed:
                continue

            poc = await capture_poc_if_enabled(
                page, self.config, payload=payload,
            )
            vt = get_vuln_type("mass_assignment")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:MASS_ASSIGNMENT-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=result.confidence,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=result.evidence,
                evidence=f"JSON body accepted: {payload}",
                evidence_type=EvidenceType.VISUAL.value,
                payload=payload,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=poc,
            ))
            return out

        return out