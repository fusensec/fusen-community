"""Log4Shell / JNDI injection check.

Submits static JNDI payloads via common headers (User-Agent,
X-Forwarded-For, Referer) and compares the response body to a
benign baseline. Any difference yields a ``-PROBABLE`` finding at
MEDIUM confidence. This is an in-band, evidence-only signal.
"""
from __future__ import annotations

import logging
from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf

logger = logging.getLogger(__name__)


_INJECTION_POINTS = (
    "User-Agent",
    "X-Forwarded-For",
    "Referer",
)


class Log4shellCheck(BaseCheck):
    """Log4Shell / JNDI injection (in-band signal only)."""

    name = "log4shell"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        return await self._run_inband(page, context, url)

    async def _run_inband(
        self, page: Page, context: BrowserContext, url: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        payloads = build_payload_set(
            "log4shell", include_evasion=True,
            waf_name=detected_waf(self.config),
        )

        for header_name in _INJECTION_POINTS:
            for payload in payloads[:3]:
                try:
                    resp = await context.request.get(
                        url,
                        headers={header_name: payload},
                        timeout=8000,
                        max_redirects=0,
                    )
                    body = await resp.text()
                except Exception:
                    continue

                try:
                    base_resp = await context.request.get(
                        url,
                        headers={header_name: "baseline"},
                        timeout=8000,
                        max_redirects=0,
                    )
                    base_body = await base_resp.text()
                except Exception:
                    base_body = ""

                result = self.confirmer.confirm(
                    "log4shell", payload, body, base_body, 0, 0,
                )
                if not result.confirmed:
                    continue

                poc = await capture_poc_if_enabled(
                    page, self.config, payload=payload,
                )
                vt = get_vuln_type("log4shell")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:LOG4SHELL-PROBABLE",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="MEDIUM",
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=result.evidence,
                    evidence=(
                        f"JNDI payload submitted in {header_name} "
                        f"header; response behavior changed"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    poc_screenshot=poc,
                ))
                return out

        return out
