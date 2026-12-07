"""Host header injection check.

Per-page, not per-field. The attack lives in the request, not in a
form. Sends the page URL with a forged Host header and looks for
the forged value in security-relevant contexts:

  * Redirect Location header
  * <link rel="canonical"> value
  * <form action="..."> value
  * <a href="http://<forged>..."> on the page

Echoing the injected host in a debug page (phpinfo, error pages,
CMS diagnostics) is not the vulnerability. Those pages reflect
every request header by design and are skipped.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf


_DEBUG_PAGE_TITLES = (
    "phpinfo",
    "apache status",
    "tomcat manager",
    "server status",
    "system info",
)

# Only these contexts count as evidence of host header injection.
_HTML_PATTERNS = (
    re.compile(
        r'<link[^>]+rel=["\']canonical["\'][^>]+'
        r'href=["\']https?://evil\.example\.com',
        re.IGNORECASE,
    ),
    re.compile(
        r'<form[^>]+action=["\']https?://evil\.example\.com',
        re.IGNORECASE,
    ),
    re.compile(
        r'<a[^>]+href=["\']https?://evil\.example\.com',
        re.IGNORECASE,
    ),
)


async def _is_debug_page(page: Page) -> bool:
    try:
        title = (await page.title() or "").lower()
    except Exception:
        return False
    return any(t in title for t in _DEBUG_PAGE_TITLES)


class HostHeaderCheck(BaseCheck):
    name = "host-header"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        if await _is_debug_page(page):
            return out

        payloads = build_payload_set("host_header", include_evasion=False, waf_name=detected_waf(self.config))

        for payload in payloads[:3]:
            try:
                resp = await context.request.get(
                    url,
                    headers={"Host": payload},
                    timeout=8000,
                    max_redirects=0,
                )
                body = await resp.text()
                headers = resp.headers
            except Exception:
                continue

            # Redirect Location header is the strongest signal.
            location = headers.get("location", "") if headers else ""
            if "evil.example.com" in location.lower():
                poc = await capture_poc_if_enabled(
                    page, self.config, payload=payload,
                )
                vt = get_vuln_type("host_header")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:HOST_HEADER-CONFIRMED",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=95,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        "Host header injection: injected host used in "
                        f"redirect Location: {location[:200]}"
                    ),
                    evidence=f"Host: {payload} → Location: {location[:200]}",
                    evidence_type=EvidenceType.VISUAL.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    poc_screenshot=poc,
                ))
                break

            # HTML contexts
            matched = False
            for pat in _HTML_PATTERNS:
                if pat.search(body):
                    matched = True
                    break
            if not matched:
                continue

            poc = await capture_poc_if_enabled(
                page, self.config, payload=payload,
            )
            vt = get_vuln_type("host_header")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:HOST_HEADER-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="MEDIUM",
                confidence_score=80,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    "Host header injection: injected host used in a "
                    "canonical URL, form action, or link on the page."
                ),
                evidence=f"Host: {payload}",
                evidence_type=EvidenceType.VISUAL.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=poc,
            ))
            break

        return out