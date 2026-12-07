"""Blind SSRF via OOB.

Submits OOB SSRF payloads to three classes of entry point:

  1. URL-shaped form fields (``url``, ``redirect``, ``webhook``, ...)
  2. URL query parameters whose name suggests a fetch target
  3. Well-known HTTP headers that backend code commonly feeds into
     an outbound HTTP client (``Referer``, ``X-Forwarded-*``, ...).

Stack gating
------------
SSRF requires server-side code that fetches a URL from user input.
A pure-SPA target with only client-side JavaScript cannot be
SSRF-vulnerable unless the API it calls is itself vulnerable —
and that API is a separate host, not the one being scanned. When
the entire detected stack is client-side (``javascript``,
``typescript`` only, no server language), the check is skipped.

Run the check whenever any server-side language is present, or
when the stack is unknown.

Page-state restoration
----------------------
Form-field enumeration uses ``page.evaluate``, so the check
still verifies ``page.url == url`` at the top of ``run()`` before
enumerating. Browser-fingerprint headers (``Sec-Fetch-*``,
``Accept-Language``, ``User-Agent``) are set explicitly on the
Referer probe because some backends gate URL fetches behind those
checks.
"""
from __future__ import annotations

import logging
from typing import List
from urllib.parse import parse_qsl, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type
from dast.oob.payloads import all_payloads_for_class

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_URL_FIELD_HINTS = (
    "url", "uri", "link", "callback", "webhook",
    "next", "return", "goto", "redir", "redirect",
    "target", "dest", "destination", "feed",
    "image_url", "avatar_url", "source_url",
)

_SSRF_HEADER_INJECTION_POINTS = (
    "Referer",
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Forwarded-Server",
    "Origin",
    "User-Agent",
)

_BROWSER_FINGERPRINT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}


_PAGE_RESTORE_TIMEOUT_MS = 8000


class BlindSsrfCheck(BaseCheck):
    """Blind SSRF via out-of-band callback."""

    name = "blind-ssrf"

    def __init__(self, config, oob_correlator=None, tech_stack=None):
        super().__init__(config)
        self.oob_correlator = oob_correlator
        self.tech_stack = tech_stack
        self._header_pages_seen = 0

    def _stack_relevant(self) -> bool:
        """True when a server-side language is present, or unknown."""
        if self.tech_stack is None:
            return True
        if not self.tech_stack.has_any_signal():
            return True
        server_langs = {
            "php", "python", "ruby", "java", "csharp",
            "golang", "go", "node", "rust",
        }
        return any(
            (self.tech_stack.languages or {}).get(l, 0) >= 60
            for l in server_langs
        )

    def _oob_steps(
        self, payload: str, url: str,
        injection_point: str, vuln_label: str,
    ) -> list:
        try:
            if "://" in payload:
                host = payload.split("://", 1)[1].split("/")[0]
            else:
                host = payload.split("/")[0]
        except Exception:
            host = payload

        return [
            (
                f"Send a request to {url} with the payload as "
                f"{injection_point}."
            ),
            (
                f"Payload: {payload}"
            ),
            (
                f"If the target processes the input as described, "
                f"its backend will resolve {host} and make an "
                f"outbound connection there."
            ),
            (
                f"Watch the collaborator server for an inbound DNS "
                f"or HTTP request to {host}. The callback, carrying "
                f"the correlation ID from the payload, confirms "
                f"{vuln_label}."
            ),
        ]

    async def _attach_poc_screenshot(
        self, page, finding, payload: str,
    ) -> None:
        """Best-effort PoC overlay; never drop a finding on failure."""
        try:
            finding.poc_screenshot = await capture_poc_if_enabled(
                page, self.config,
                payload=payload, label="OOB payload",
            )
        except Exception as e:
            logger.debug("Blind SSRF: PoC capture failed: %s", e)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if (
            getattr(self.config, "oob", None) is None
            or not self.config.oob.enabled
            or self.oob_correlator is None
        ):
            return []

        if not self._stack_relevant():
            logger.debug(
                "Blind SSRF: skipped — stack is pure client-side"
            )
            return []

        vt = get_vuln_type("blind_ssrf")
        out: List[Finding] = []
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"

        oob_host = self.oob_correlator.client.oob_host(
            "PLACEHOLDER",
        )
        parts = oob_host.split(".")
        if len(parts) < 2:
            return out
        oob_domain = ".".join(parts[1:])

        await self._ensure_page_at(page, url)

        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        candidates = [
            k for k, _ in params
            if any(h in k.lower() for h in _URL_FIELD_HINTS)
        ]

        try:
            form_fields = await page.evaluate(
                """() => Array.from(
                    document.querySelectorAll(
                        'input[type="url"], input[type="text"], '
                        + 'input:not([type]), textarea'
                    )
                ).map(el => ({
                    name: (el.name || el.id || '').toLowerCase(),
                    selector: el.name
                        ? `[name="${el.name}"]`
                        : el.id ? `#${el.id}` : '',
                })).filter(f => f.selector)"""
            )
        except Exception as e:
            logger.warning(
                "Blind SSRF: form enumeration failed on %s: %s",
                url, e,
            )
            form_fields = []

        form_targets = [
            f for f in form_fields
            if any(h in f["name"] for h in _URL_FIELD_HINTS)
        ]

        logger.debug(
            "Blind SSRF: %d form field(s) on %s, %d target(s): %r",
            len(form_fields), url, len(form_targets),
            [f["name"] for f in form_targets],
        )

        for param_name in candidates[:2]:
            await self._fire_url_param(
                page, context, parsed, param_name, vt, scan_id,
                oob_domain, out,
            )

        for target in form_targets[:2]:
            await self._fire_form_field(
                page, context, url, target, vt, scan_id,
                oob_domain, out,
            )

        if self._header_pages_seen < 3:
            headers_to_test = _SSRF_HEADER_INJECTION_POINTS
        else:
            headers_to_test = ("Referer",)
        self._header_pages_seen += 1

        for header_name in headers_to_test:
            await self._fire_header(
                page, context, url, header_name, vt, scan_id,
                oob_domain, out,
            )

        return out

    async def _ensure_page_at(self, page, target_url: str) -> None:
        try:
            current = page.url or ""
        except Exception:
            current = ""
        if current == target_url:
            return
        try:
            logger.debug(
                "Blind SSRF: page at %r, restoring to %r",
                current, target_url,
            )
            await page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=_PAGE_RESTORE_TIMEOUT_MS,
            )
        except Exception as e:
            logger.debug(
                "Blind SSRF: page restore to %s failed: %s",
                target_url, e,
            )

    async def _fire_url_param(
        self, page, context, parsed, param_name, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SSRF-CONFIRMED",
            category=vt.label,
            url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
            field_name=param_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"SSRF payload submitted to '{param_name}'. "
                f"Awaiting callback."
            ),
            evidence=f"Param: {param_name}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            ],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_ssrf",
        )
        payloads = all_payloads_for_class(
            "blind_ssrf", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        test_url = f"{base}?{param_name}={payload}"
        try:
            await context.request.get(
                test_url,
                timeout=8000,
                max_redirects=0,
            )
            logger.info(
                "Blind SSRF: submitted to param %s", param_name,
            )
            finding.payload = payload
            finding.evidence = (
                f"Param: {param_name}\nPayload: {payload}"
            )
            await self._attach_poc_screenshot(page, finding, payload)
            finding.exploitation_steps = self._oob_steps(
                payload=payload,
                url=base,
                injection_point=f"the '{param_name}' query parameter",
                vuln_label=vt.label,
            )
            findings.append(finding)
        except Exception as e:
            logger.warning(
                "Blind SSRF: param %s request failed on %s: %s",
                param_name, test_url, e,
            )

    async def _fire_form_field(
        self, page, context, url, target, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SSRF-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=target["name"],
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"SSRF payload submitted to "
                f"'{target['name']}'. Awaiting callback."
            ),
            evidence=f"Field: {target['name']}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_ssrf",
        )
        payloads = all_payloads_for_class(
            "blind_ssrf", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]
        try:
            await context.request.post(
                url,
                form={target["name"]: payload},
                timeout=10000,
                max_redirects=0,
            )
            logger.info(
                "Blind SSRF: submitted to field %s", target["name"],
            )
            finding.payload = payload
            finding.evidence = (
                f"Field: {target['name']}\nPayload: {payload}"
            )
            await self._attach_poc_screenshot(page, finding, payload)
            finding.exploitation_steps = self._oob_steps(
                payload=payload,
                url=url,
                injection_point=f"the '{target['name']}' form field",
                vuln_label=vt.label,
            )
            findings.append(finding)
        except Exception as e:
            logger.warning(
                "Blind SSRF: field %s request failed on %s: %s",
                target["name"], url, e,
            )

    async def _fire_header(
        self, page, context, url, header_name, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SSRF-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=header_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"SSRF payload submitted in the {header_name} "
                f"header. Awaiting out-of-band callback."
            ),
            evidence=f"Header: {header_name}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_ssrf",
        )
        payloads = all_payloads_for_class(
            "blind_ssrf", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]

        if header_name.lower() == "referer":
            req_headers = dict(_BROWSER_FINGERPRINT_HEADERS)
            req_headers["Referer"] = payload
        else:
            req_headers = {header_name: payload}

        try:
            resp = await context.request.get(
                url,
                headers=req_headers,
                timeout=10000,
                max_redirects=0,
            )
            logger.info(
                "Blind SSRF: submitted to header %s on %s "
                "(HTTP %d)",
                header_name, url, resp.status,
            )
            finding.payload = payload
            finding.evidence = (
                f"Header: {header_name}\nPayload: {payload}"
            )
            await self._attach_poc_screenshot(page, finding, payload)
            finding.exploitation_steps = self._oob_steps(
                payload=payload,
                url=url,
                injection_point=f"the {header_name} header",
                vuln_label=vt.label,
            )
            findings.append(finding)
        except Exception as e:
            logger.warning(
                "Blind SSRF: header %s request failed on %s: %s",
                header_name, url, e,
            )