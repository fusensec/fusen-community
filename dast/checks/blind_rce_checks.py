"""Blind RCE via OOB.

Submits blind RCE payloads to URL parameters and form fields whose
name suggests a shell-invoked operation.

Field hints include the common injection points in real-world
apps: explicit command params, network target fields, filename
fields that may reach a shell tool, and feedback/mail fields that
often get piped through ``sendmail`` or ``procmail``.

Stack gating
------------
Blind RCE requires server-side code that spawns a shell. Pure-JS
frontends (React/Vue/Angular SPAs with no server-side rendering)
have no shell to reach. When the detected stack contains no
server-side language, the check is skipped.

Page-state restoration
----------------------
Blind checks run in sequence. ``BlindXxeCheck`` submits an HTML
form on the test page, which navigates the browser away from
``url``. Every subsequent blind check verifies
``page.url == url`` at the start of ``run()`` and navigates back
if it differs.

Fill strategy
-------------
``page.fill`` performs Playwright actionability checks. On some
pages those checks fail for reasons unrelated to the input's
actual state. ``_fill_field`` falls back to ``page.evaluate``
to set ``el.value`` and dispatch ``input``/``change`` events.

Only runs when ``config.oob.enabled`` is True.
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


_CMD_FIELD_HINTS = (
    "cmd", "command", "exec", "execute", "run", "shell", "bash",
    "sh", "powershell", "cmdline", "argv",
    "host", "hostname", "ip", "addr", "address", "server",
    "domain", "target_host", "dest", "destination",
    "ping", "traceroute", "nslookup", "dig", "whois",
    "filename", "filepath", "file_path", "path", "dir",
    "folder", "upload", "attachment",
    "email", "mail", "to", "from", "reply_to", "sender",
    "subject", "message", "body", "content", "text",
    "feedback", "contact", "name", "title", "description",
    "note", "comment", "reason",
    "q", "query", "search", "term", "keyword", "filter",
)


_PAGE_RESTORE_TIMEOUT_MS = 8000


class BlindRceCheck(BaseCheck):
    """Blind RCE via out-of-band callback."""

    name = "blind-rce"

    def __init__(self, config, oob_correlator=None, tech_stack=None):
        super().__init__(config)
        self.oob_correlator = oob_correlator
        self.tech_stack = tech_stack

    def _stack_relevant(self) -> bool:
        """True when a server-side language is present, or unknown."""
        if self.tech_stack is None:
            return True
        if not self.tech_stack.has_any_signal():
            return True
        server_langs = {
            "php", "python", "ruby", "java", "csharp",
            "golang", "go",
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
            logger.debug("Blind RCE: PoC capture failed: %s", e)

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
                "Blind RCE: skipped — no server-side language detected"
            )
            return []

        vt = get_vuln_type("blind_rce")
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
            if any(h in k.lower() for h in _CMD_FIELD_HINTS)
        ]

        try:
            form_fields = await page.evaluate(
                """() => Array.from(
                    document.querySelectorAll(
                        'input[type="text"], input[type="email"], '
                        + 'input[type="tel"], input[type="search"], '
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
                "Blind RCE: form enumeration failed on %s: %s",
                url, e,
            )
            form_fields = []

        form_targets = [
            f for f in form_fields
            if any(h in f["name"] for h in _CMD_FIELD_HINTS)
        ]

        logger.debug(
            "Blind RCE: %d form field(s) on %s, %d target(s): %r",
            len(form_fields), url, len(form_targets),
            [f["name"] for f in form_targets],
        )

        for param_name in candidates[:2]:
            await self._fire_url_param(
                page, parsed, param_name, vt, scan_id,
                oob_domain, out,
            )
            await self._ensure_page_at(page, url)

        for target in form_targets[:3]:
            await self._fire_form_field(
                page, url, target, vt, scan_id,
                oob_domain, out,
            )
            await self._ensure_page_at(page, url)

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
                "Blind RCE: page at %r, restoring to %r",
                current, target_url,
            )
            await page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=_PAGE_RESTORE_TIMEOUT_MS,
            )
        except Exception as e:
            logger.debug(
                "Blind RCE: page restore to %s failed: %s",
                target_url, e,
            )

    async def _fill_field(
        self, page, selector: str, value: str,
    ) -> bool:
        try:
            await page.fill(selector, value)
            return True
        except Exception as e:
            logger.debug(
                "Blind RCE: page.fill on %r failed: %s "
                "— falling back to page.evaluate",
                selector, e,
            )

        try:
            ok = await page.evaluate(
                """([sel, val]) => {
                    const el = document.querySelector(sel);
                    if (!el) return false;
                    el.focus();
                    el.value = val;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                    return true;
                }""",
                [selector, value],
            )
            if ok:
                return True
            logger.warning(
                "Blind RCE: fallback evaluate found no element "
                "for selector %r on %s",
                selector, page.url,
            )
            return False
        except Exception as e:
            logger.warning(
                "Blind RCE: fallback evaluate on %r failed: %s",
                selector, e,
            )
            return False

    async def _fire_url_param(
        self, page, parsed, param_name, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_RCE-CONFIRMED",
            category=vt.label,
            url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
            field_name=param_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Command injection payload submitted to "
                f"'{param_name}'. Awaiting callback."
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
            finding, scan_id, vuln_class="blind_rce",
        )
        payloads = all_payloads_for_class(
            "blind_rce", correlation_id, oob_domain,
        )
        if not payloads:
            return
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for payload in payloads[:2]:
            test_url = f"{base}?{param_name}={payload}"
            try:
                await page.goto(
                    test_url, wait_until="domcontentloaded",
                    timeout=8000,
                )
            except Exception:
                continue
        finding.payload = payloads[0]
        finding.evidence = (
            f"Param: {param_name}\nPayload: {payloads[0]}"
        )
        await self._attach_poc_screenshot(page, finding, finding.payload)
        finding.exploitation_steps = self._oob_steps(
            payload=payloads[0],
            url=base,
            injection_point=f"the '{param_name}' query parameter",
            vuln_label=vt.label,
        )
        findings.append(finding)
        logger.info(
            "Blind RCE: submitted to param %s", param_name,
        )

    async def _fire_form_field(
        self, page, url, target, vt, scan_id, oob_domain, findings,
    ) -> None:
        await self._ensure_page_at(page, url)

        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_RCE-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=target["name"],
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Command injection payload submitted to "
                f"'{target['name']}'. Awaiting callback."
            ),
            evidence=f"Field: {target['name']}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_rce",
        )
        payloads = all_payloads_for_class(
            "blind_rce", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]

        filled = await self._fill_field(
            page, target["selector"], payload,
        )
        if not filled:
            logger.warning(
                "Blind RCE: could not fill %r on %s — skipping "
                "injection for this field",
                target["selector"], url,
            )
            return

        try:
            async with page.expect_navigation(
                wait_until="domcontentloaded", timeout=6000,
            ):
                await page.evaluate(
                    """(sel) => {
                        const el = document.querySelector(sel);
                        if (el && el.form) el.form.submit();
                    }""",
                    target["selector"],
                )
        except Exception:
            pass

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
        logger.info(
            "Blind RCE: submitted to field %s", target["name"],
        )