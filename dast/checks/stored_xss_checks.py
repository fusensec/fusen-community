"""Stored (persistent) XSS check.

Finds comment/message/guestbook-style forms, posts a unique benign
marker payload directly to the form action, and then re-fetches the
current URL plus up to two sibling links. If the marker comes back
as unescaped markup, the application persisted the attacker input
and rendered it without output encoding — a stored XSS.
"""
from __future__ import annotations

import logging
import secrets
from typing import List
from urllib.parse import urljoin, urlsplit

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_TIMEOUT_MS = 8000
_MAX_FORMS = 2
_MAX_SIBLINGS = 2

_FORM_JS = """() => {
    const hint = /comment|message|name|guestbook|note|feedback|review|title|body|content|text/i;
    const skip = /hidden|submit|button|password|checkbox|radio|file/i;
    const out = [];
    for (const form of document.querySelectorAll('form')) {
        const fields = [];
        let candidate = '';
        for (const el of form.querySelectorAll('input, textarea')) {
            const name = el.name || '';
            if (!name) continue;
            const type = (el.getAttribute('type') ||
                (el.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase();
            if (skip.test(type)) continue;
            fields.push({name: name, type: type});
            if (!candidate && hint.test(name)) candidate = name;
        }
        if (!candidate) continue;
        out.push({
            action: form.getAttribute('action') || '',
            method: (form.getAttribute('method') || 'GET').toUpperCase(),
            fields: fields,
            candidate: candidate
        });
    }
    return out.slice(0, 2);
}"""

_LINKS_JS = """() => Array.from(document.querySelectorAll('a[href]'))
    .map(a => a.href)"""


def _marker_unescaped(content: str, marker: str, tag: str = "img") -> bool:
    """True when the marker sits inside a real (not &lt;) HTML tag."""
    if not content or not marker:
        return False
    low = content.lower()
    idx = low.find(marker.lower())
    if idx < 0:
        return False
    start = max(0, idx - 220)
    end = min(len(low), idx + 220)
    window = low[start:end]
    if f"<{tag}" in window:
        return True
    if f"&lt;{tag}" in window:
        return False
    relative = idx - start
    lt = window.rfind("<", 0, relative)
    gt = window.find(">", relative)
    return lt != -1 and gt != -1 and lt < relative < gt


class StoredXssCheck(BaseCheck):
    """Confirms stored XSS via marker round-trip through the server."""

    name = "stored-xss"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        marker = "FUSEN_STORED_" + secrets.token_hex(6)
        payload = f'<img src=x onerror="{marker}">'

        # --- 1. Locate candidate forms --------------------------------
        try:
            forms = await page.evaluate(_FORM_JS) or []
        except Exception as exc:
            logger.debug("Stored XSS: form discovery failed: %s", exc)
            return out
        if not forms:
            return out

        # --- 2. Collect up to two sibling links -----------------------
        siblings: List[str] = []
        try:
            host = urlsplit(url).netloc
            for href in (await page.evaluate(_LINKS_JS)) or []:
                if not href:
                    continue
                if urlsplit(href).netloc != host:
                    continue
                if href == url or href in siblings:
                    continue
                siblings.append(href)
                if len(siblings) >= _MAX_SIBLINGS:
                    break
        except Exception as exc:
            logger.debug("Stored XSS: link collection failed: %s", exc)

        # --- 3. Submit payload, then verify (bounded) -----------------
        for form in forms[:_MAX_FORMS]:
            action = urljoin(url, form.get("action") or "")
            candidate = form.get("candidate", "")
            method = (form.get("method") or "GET").upper()

            data = {}
            for field in form.get("fields", []):
                name = field.get("name", "")
                if not name:
                    continue
                data[name] = payload if name == candidate else "fusen_test"

            try:
                if method == "GET":
                    await context.request.get(
                        action, params=data, timeout=_TIMEOUT_MS,
                    )
                else:
                    await context.request.post(
                        action, data=data, timeout=_TIMEOUT_MS,
                    )
            except Exception as exc:
                logger.debug(
                    "Stored XSS: submission to %s failed: %s", action, exc
                )
                continue

            # Re-fetch the same URL and up to two sibling links (3 fetches).
            for fetch_url in [url] + siblings[:_MAX_SIBLINGS]:
                try:
                    response = await context.request.get(
                        fetch_url, timeout=_TIMEOUT_MS,
                    )
                    body = await response.text()
                except Exception as exc:
                    logger.debug(
                        "Stored XSS: re-fetch of %s failed: %s",
                        fetch_url, exc,
                    )
                    continue

                if not _marker_unescaped(body, marker, "img"):
                    continue

                vt = get_vuln_type("stored_xss")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:STORED-XSS",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"A payload submitted to field '{candidate}' of the "
                        f"form at '{action}' was persisted and rendered "
                        f"unescaped at {fetch_url}. Any visitor to that "
                        f"page would execute the injected markup."
                    ),
                    evidence=(
                        f"Form action: {action}\n"
                        f"Field: {candidate}\n"
                        f"Payload: {payload}\n"
                        f"Unescaped marker {marker} found in response "
                        f"from {fetch_url}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    payload=payload,
                    field_name=candidate,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url, action, fetch_url],
                ))
                return out

        return out
