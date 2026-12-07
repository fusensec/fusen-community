"""Blind SQL injection via OOB.

Submits blind SQLi payloads to three entry points:

  1. URL parameters whose name suggests SQL relevance.
  2. Form fields whose name suggests SQL relevance.
  3. Every cookie on the request.

Stack gating
------------
Blind SQLi is broadly applicable — no stack is automatically
excluded. The hook exists so the method returns the same shape
as the other three blind checks, which do have gating. Future
enhancement: when the SAST side has already told us the target
is SQLite-only (rare callback-exposing engine), the class could
be skipped. For now ``_stack_relevant()`` returns True.

Page-state restoration
----------------------
Every blind check that needs page state verifies
``page.url == url`` at the start and navigates back if it
differs. ``_fire_form_field`` re-checks before each fill.

Only runs when ``config.oob.enabled`` is True.
"""
from __future__ import annotations

import logging
import re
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


_SQL_FIELD_HINTS = (
    "id", "_id", "uid", "user_id", "account_id", "order_id",
    "product_id", "item_id", "record_id", "customer_id",
    "uuid", "guid",
    "username", "user", "login", "email",
    "q", "query", "search", "filter", "where", "keyword",
    "term", "term_id",
    "sort", "order", "orderby", "order_by", "column", "field",
    "from", "to", "start", "end", "date_from", "date_to",
    "start_date", "end_date", "year", "month",
)


# Cover every DBMS family in the OOB template set (MSSQL, Oracle,
# PostgreSQL, MySQL/MariaDB) rather than silently truncating to the
# first six, which were mostly MSSQL and never reached Postgres.
_MAX_PAYLOADS_PER_FIELD = 16
_MAX_COOKIES_TO_TEST = 10
_PAGE_RESTORE_TIMEOUT_MS = 8000


def _is_sql_field(name: str) -> bool:
    if not name:
        return False
    lower = name.lower()
    for hint in _SQL_FIELD_HINTS:
        pattern = rf"(?<![a-zA-Z0-9]){re.escape(hint)}(?![a-zA-Z0-9])"
        if re.search(pattern, lower):
            return True
    return False


class BlindSqliCheck(BaseCheck):
    """Blind SQL injection via out-of-band callback."""

    name = "blind-sqli"

    def __init__(self, config, oob_correlator=None, tech_stack=None):
        super().__init__(config)
        self.oob_correlator = oob_correlator
        self.tech_stack = tech_stack

    def _stack_relevant(self) -> bool:
        """Blind SQLi is applicable to every stack. Hook exists for
        symmetry with the other blind checks."""
        return True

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
            logger.debug("Blind SQLi: PoC capture failed: %s", e)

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
            return []

        vt = get_vuln_type("blind_sqli")
        out: List[Finding] = []
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"

        oob_host = self.oob_correlator.client.oob_host("PLACEHOLDER")
        parts = oob_host.split(".")
        if len(parts) < 2:
            logger.debug(
                "Blind SQLi: cannot derive oob_domain from %r",
                oob_host,
            )
            return out
        oob_domain = ".".join(parts[1:])

        await self._ensure_page_at(page, url)

        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        candidates = [k for k, _ in params if _is_sql_field(k)]

        try:
            form_fields = await page.evaluate(
                """() => Array.from(
                    document.querySelectorAll(
                        'input[type="text"], input[type="number"], '
                        + 'input[type="search"], input[type="email"], '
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
                "Blind SQLi: form enumeration failed on %s: %s",
                url, e,
            )
            form_fields = []

        form_targets = [
            f for f in form_fields if _is_sql_field(f["name"])
        ]

        logger.debug(
            "Blind SQLi: %d form field(s) on %s, %d target(s): %r",
            len(form_fields), url, len(form_targets),
            [f["name"] for f in form_targets],
        )

        for param_name in candidates[:2]:
            await self._fire_url_param(
                page, parsed, param_name, vt, scan_id,
                oob_domain, out,
            )

        for target in form_targets[:2]:
            await self._fire_form_field(
                page, url, target, vt, scan_id,
                oob_domain, out,
            )

        try:
            cookies = await context.cookies(url)
        except Exception:
            cookies = []

        seen_names: set = set()
        for c in cookies[:_MAX_COOKIES_TO_TEST]:
            name = (c.get("name") or "").strip()
            if not name or name in seen_names:
                continue
            seen_names.add(name)
            await self._fire_cookie(
                page, context, url, name, vt, scan_id,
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
                "Blind SQLi: page at %r, restoring to %r",
                current, target_url,
            )
            await page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=_PAGE_RESTORE_TIMEOUT_MS,
            )
        except Exception as e:
            logger.debug(
                "Blind SQLi: page restore to %s failed: %s",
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
                "Blind SQLi: page.fill on %r failed: %s "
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
                "Blind SQLi: fallback evaluate found no element "
                "for selector %r on %s",
                selector, page.url,
            )
            return False
        except Exception as e:
            logger.warning(
                "Blind SQLi: fallback evaluate on %r failed: %s",
                selector, e,
            )
            return False

    async def _fire_url_param(
        self, page, parsed, param_name, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SQLI-CONFIRMED",
            category=vt.label,
            url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
            field_name=param_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Blind SQLi payload submitted to '{param_name}'. "
                f"Awaiting out-of-band callback."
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
            finding, scan_id, vuln_class="blind_sqli",
        )
        payloads = all_payloads_for_class(
            "blind_sqli", correlation_id, oob_domain,
        )
        if not payloads:
            return
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for payload in payloads[:_MAX_PAYLOADS_PER_FIELD]:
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
            f"Param: {param_name}\n"
            f"Payloads attempted ({len(payloads[:_MAX_PAYLOADS_PER_FIELD])}):\n"
            + "\n".join(f"  - {p[:200]}" for p in payloads[
                :_MAX_PAYLOADS_PER_FIELD
            ])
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
            "Blind SQLi: submitted to param %s", param_name,
        )

    async def _fire_form_field(
        self, page, url, target, vt, scan_id, oob_domain, findings,
    ) -> None:
        await self._ensure_page_at(page, url)
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SQLI-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=target["name"],
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Blind SQLi payload submitted to "
                f"'{target['name']}'. Awaiting out-of-band callback."
            ),
            evidence=f"Field: {target['name']}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_sqli",
        )
        payloads = all_payloads_for_class(
            "blind_sqli", correlation_id, oob_domain,
        )
        if not payloads:
            return
        payload = payloads[0]

        # Try every DBMS payload. Re-navigate before each attempt so a
        # previous submission cannot leave the selector stale, and keep
        # going when one payload fails to fill or submit.
        submitted = 0
        for index, candidate in enumerate(
            payloads[:_MAX_PAYLOADS_PER_FIELD]
        ):
            if index:
                try:
                    await page.goto(
                        url, wait_until="domcontentloaded", timeout=8000,
                    )
                except Exception:
                    continue
            filled = await self._fill_field(
                page, target["selector"], candidate,
            )
            if not filled:
                continue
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
                submitted += 1
            except Exception:
                # Some forms submit without a navigation event; the
                # request still fires, so count it as an attempt.
                submitted += 1
        if not submitted:
            logger.warning(
                "Blind SQLi: no payload could be submitted to %r on %s",
                target["selector"], url,
            )
            return
        finding.exploitation_steps = self._oob_steps(
            payload=payload,
            url=url,
            injection_point=f"the '{target['name']}' form field",
            vuln_label=vt.label,
        )
        finding.payload = payload
        finding.evidence = (
            f"Field: {target['name']}\n"
            f"Payloads attempted ({submitted}):\n"
            + "\n".join(f"  - {p[:200]}" for p in payloads[
                :_MAX_PAYLOADS_PER_FIELD
            ])
        )
        await self._attach_poc_screenshot(page, finding, payload)
        findings.append(finding)
        logger.info(
            "Blind SQLi: submitted to field %s", target["name"],
        )

    async def _fire_cookie(
        self, page, context, url, cookie_name, vt, scan_id,
        oob_domain, findings,
    ) -> None:
        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_SQLI-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=cookie_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Blind SQLi payload submitted in cookie "
                f"'{cookie_name}'. Awaiting out-of-band callback."
            ),
            evidence=f"Cookie: {cookie_name}",
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_sqli",
        )
        payloads = all_payloads_for_class(
            "blind_sqli", correlation_id, oob_domain,
        )
        if not payloads:
            return

        fired = False
        for payload in payloads[:_MAX_PAYLOADS_PER_FIELD]:
            try:
                await context.request.get(
                    url,
                    headers={"Cookie": f"{cookie_name}={payload}"},
                    timeout=8000,
                    max_redirects=0,
                )
                fired = True
            except Exception:
                continue
        if not fired:
            logger.warning(
                "Blind SQLi: cookie %s requests failed on %s",
                cookie_name, url,
            )
            return
        finding.exploitation_steps = self._oob_steps(
            payload=payloads[0],
            url=url,
            injection_point=f"the '{cookie_name}' cookie",
            vuln_label=vt.label,
        )
        finding.payload = payloads[0]
        finding.evidence = (
            f"Cookie: {cookie_name}\n"
            f"Payloads attempted ({len(payloads[:_MAX_PAYLOADS_PER_FIELD])}):\n"
            + "\n".join(f"  - {p[:200]}" for p in payloads[
                :_MAX_PAYLOADS_PER_FIELD
            ])
        )
        await self._attach_poc_screenshot(page, finding, finding.payload)
        findings.append(finding)
        logger.info(
            "Blind SQLi: submitted to cookie %s", cookie_name,
        )