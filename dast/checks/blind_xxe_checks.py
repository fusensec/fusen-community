"""Blind XXE via OOB.

Submits OOB XXE payloads to three classes of entry point:

  1. Form fields whose name suggests an XML-consuming endpoint
     (``xml``, ``soap``, ``feed``, ``svg``, ...). The payload is
     filled into the field and submitted through the browser.
  2. POST forms whose enctype is XML or unspecified. The payload
     is sent as the entire request body via an API POST.
  3. The current page URL, used as a last-ditch POST target.

Stack gating
------------
XXE parsers that resolve external entities exist in Java,
.NET, PHP, and Python (lxml). Node, Go, and Rust default parsers
disable external entity resolution, so running the full XXE
payload set against a confirmed Node/Go/Rust stack wastes OOB
pending budget without any realistic chance of a callback.

``_stack_relevant()`` returns False when the detected stack is
entirely Node/Go/Rust. When the stack is unknown or has
overlapping signals (e.g. a Python backend served by a Node
proxy), it returns True — conservative on false negatives.

Page-state restoration
----------------------
Path 1 submits a form through the browser, which navigates away
from ``url``. Without a restore before each iteration, the next
fill runs against the form's response document and every
subsequent field injection is skipped. Both ``run()`` (between
iterations) and ``_fire_form_field`` (defensively, at entry)
restore the page.

Only runs when ``config.oob.enabled`` is True. Every emitted
finding is pending; the OOB poller resolves it after the scan.
"""
from __future__ import annotations

import logging
from typing import List
from urllib.parse import urljoin

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type
from dast.oob.payloads import all_payloads_for_class

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_XML_FIELD_HINTS = (
    "xml", "soap", "feed", "rss", "sitemap", "manifest",
    "svg", "import", "upload",
)

_PAGE_RESTORE_TIMEOUT_MS = 8000


class BlindXxeCheck(BaseCheck):
    """Blind XXE via out-of-band callback."""

    name = "blind-xxe"

    def __init__(self, config, oob_correlator=None, tech_stack=None):
        super().__init__(config)
        self.oob_correlator = oob_correlator
        self.tech_stack = tech_stack

    def _stack_relevant(self) -> bool:
        """True when the stack could plausibly resolve XXE entities.

        Skip only when every detected language is one whose default
        XML parser disables external entities. Unknown → run.
        """
        if self.tech_stack is None:
            return True
        if not self.tech_stack.has_any_signal():
            return True
        non_xxe = {"node", "golang", "go", "rust"}
        detected = {
            k for k, v in (self.tech_stack.languages or {}).items()
            if v >= 60
        }
        if not detected:
            return True
        return not detected.issubset(non_xxe)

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
            logger.debug("Blind XXE: PoC capture failed: %s", e)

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
                "Blind XXE: skipped — stack is Node/Go/Rust only"
            )
            return []

        vt = get_vuln_type("blind_xxe")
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

        # --- Path 1: named XML fields ---
        try:
            fields = await page.evaluate(
                """() => Array.from(
                    document.querySelectorAll(
                        'input[type="text"], input:not([type]), textarea'
                    )
                ).map(el => ({
                    name: (el.name || el.id || '').toLowerCase(),
                    selector: el.name
                        ? `[name="${el.name}"]`
                        : el.id ? `#${el.id}` : '',
                })).filter(f => f.selector)"""
            )
        except Exception:
            fields = []

        named_targets = [
            f for f in fields
            if any(h in f["name"] for h in _XML_FIELD_HINTS)
        ]
        for target in named_targets[:2]:
            await self._fire_form_field(
                page, url, target, vt, scan_id, oob_domain, out,
            )
            await self._ensure_page_at(page, url)

        # --- Path 2: POST forms ---
        try:
            forms = await page.evaluate(
                """() => Array.from(document.querySelectorAll('form'))
                    .filter(f => (f.getAttribute('method') || '')
                        .toUpperCase() === 'POST')
                    .map(f => ({
                        action: f.getAttribute('action') || '',
                        enctype: (f.getAttribute('enctype') || '')
                            .toLowerCase(),
                    }))
                    .filter(f => f.enctype === '' 
                        || f.enctype.includes('xml'))"""
            )
        except Exception:
            forms = []

        seen_actions: set = set()
        for form in forms[:3]:
            action_raw = (form.get("action") or "").strip()
            try:
                action = urljoin(url, action_raw) if action_raw else url
            except Exception:
                action = url
            if action in seen_actions:
                continue
            seen_actions.add(action)
            await self._fire_xml_body(
                page, context, action, vt, scan_id, oob_domain,
                f"Form action ({action_raw or '/'})", out,
            )

        # --- Path 3: current URL ---
        if url not in seen_actions:
            await self._fire_xml_body(
                page, context, url, vt, scan_id, oob_domain,
                "Current page URL", out,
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
                "Blind XXE: page at %r, restoring to %r",
                current, target_url,
            )
            await page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=_PAGE_RESTORE_TIMEOUT_MS,
            )
        except Exception as e:
            logger.debug(
                "Blind XXE: page restore to %s failed: %s",
                target_url, e,
            )

    async def _fire_form_field(
        self, page, url, target, vt, scan_id, oob_domain, findings,
    ) -> None:
        await self._ensure_page_at(page, url)

        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_XXE-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=target["name"],
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"XXE payload submitted to '{target['name']}'. "
                f"Awaiting callback."
            ),
            evidence=f"Field: {target['name']}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_xxe",
        )
        payloads = all_payloads_for_class(
            "blind_xxe", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]

        try:
            await page.fill(target["selector"], payload)
        except Exception:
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
            f"Field: {target['name']}\nPayload: {payload[:200]}"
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
            "Blind XXE: submitted to field %s", target["name"],
        )

    async def _fire_xml_body(
        self, page, context, action, vt, scan_id, oob_domain,
        evidence_label, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_XXE-CONFIRMED",
            category=vt.label,
            url=action,
            field_name="body",
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"XXE payload POSTed as XML body to "
                f"{evidence_label}. Awaiting callback."
            ),
            evidence=f"{evidence_label}: {action}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[action],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_xxe",
        )
        payloads = all_payloads_for_class(
            "blind_xxe", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]
        try:
            resp = await context.request.post(
                action,
                data=payload.encode("utf-8"),
                headers={
                    "Content-Type": "application/xml",
                    "Accept": "application/xml, text/xml, */*",
                },
                timeout=10000,
                max_redirects=0,
            )
            logger.info(
                "Blind XXE: submitted to %s (HTTP %d)",
                action, resp.status,
            )
            finding.payload = payload
            finding.evidence = (
                f"{evidence_label}: {action}\n"
                f"Payload: {payload[:200]}"
            )
            await self._attach_poc_screenshot(page, finding, payload)
            finding.exploitation_steps = self._oob_steps(
                payload=payload,
                url=action,
                injection_point=(
                    f"the XML request body ({evidence_label})"
                ),
                vuln_label=vt.label,
            )
            findings.append(finding)
        except Exception as e:
            logger.warning(
                "Blind XXE: %s failed: %s", action, e,
            )