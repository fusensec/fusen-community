"""CRLF injection / HTTP response splitting check.

Per-page. Takes the crawled page URL and appends CRLF payloads to
its existing query parameters.

Confirmation is strict: a real CRLF injection places a new header
in the *response headers*. A payload that merely appears in the
response *body* is a reflection (XSS-adjacent), not response
splitting, and is reported with much lower confidence so an
operator can distinguish the two.

The earlier version combined body and headers into one string and
matched either — which produced false positives on any page that
reflected the payload. This version checks the two channels
separately and records which one fired in the evidence text.
"""
from __future__ import annotations

from typing import List
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.confirmer import ConfirmationResult
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf


# Header name used in every CRLF payload. Chosen so the check can
# look for a specific, unlikely-to-appear-naturally header.
_INJECTED_HEADER = "injected-header"


class CrlfCheck(BaseCheck):
    name = "crlf"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            return out

        payloads = build_payload_set("crlf", include_evasion=False, waf_name=detected_waf(self.config))

        # Try only the first parameter to bound runtime.
        for param_name, _ in params[:1]:
            for payload in payloads[:3]:
                pairs = [
                    (k, payload if k == param_name else v)
                    for k, v in params
                ]
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    "", urlencode(pairs), "",
                ))
                try:
                    resp = await context.request.get(
                        test_url, timeout=8000, max_redirects=0,
                    )
                    body = await resp.text()
                    headers = resp.headers
                except Exception:
                    continue

                # --- Channel 1: response headers ------------------
                # A genuine CRLF injection means the injected header
                # name is now an actual HTTP response header.
                header_injected = any(
                    k.lower() == _INJECTED_HEADER
                    for k in headers.keys()
                )

                if header_injected:
                    result = ConfirmationResult(
                        True,
                        (
                            "CRLF injection: injected header "
                            f"'{_INJECTED_HEADER}' appeared in HTTP "
                            f"response headers"
                        ),
                        95,
                        "visual",
                    )
                else:
                    # --- Channel 2: body reflection -------------
                    # The payload leaked into the body. This is a
                    # reflection, which the XSS check handles. We
                    # report it at low confidence so it shows up
                    # but does not compete with genuine CRLF.
                    body_reflects = (
                        f"{_INJECTED_HEADER}: 1" in body
                        or f"{_INJECTED_HEADER}:1" in body
                    )
                    if body_reflects:
                        result = ConfirmationResult(
                            True,
                            (
                                "Header content reflected in "
                                "response body (likely input "
                                "reflection, not CRLF response "
                                "splitting)"
                            ),
                            45,
                            "visual",
                        )
                    else:
                        continue

                poc = await capture_poc_if_enabled(
                    page, self.config, payload=payload,
                )
                vt = get_vuln_type("crlf")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:CRLF-CONFIRMED",
                    category=vt.label,
                    url=test_url,
                    severity=(
                        vt.default_severity
                        if header_injected else "LOW"
                    ),
                    confidence=(
                        "HIGH" if header_injected else "LOW"
                    ),
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=result.evidence,
                    evidence=(
                        f"Parameter '{param_name}' with CRLF "
                        f"payload"
                    ),
                    evidence_type=EvidenceType.VISUAL.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[test_url],
                    poc_screenshot=poc,
                ))
                return out

        return out