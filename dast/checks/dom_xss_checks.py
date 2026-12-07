"""DOM-based XSS check.

Looks for JavaScript that flows an attacker-controllable browser
source (``location.hash``, ``location.search``, ``document.URL``,
``document.referrer``) into an HTML/execution sink (``innerHTML``,
``document.write``, ``eval``, ``setAttribute('href', ...)``, ...).
When such a flow is found, the check navigates to the page with a
unique marker in the URL fragment and in a query parameter, then
reads the live DOM looking for the marker reflected as *unescaped*
markup rather than as inert text.
"""
from __future__ import annotations

import logging
import re
import secrets
from typing import List
from urllib.parse import (
    parse_qsl,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_TIMEOUT_MS = 8000
_MAX_EXTERNAL_SCRIPTS = 6

_SINK_PATTERNS = (
    re.compile(r"\.innerHTML\s*="),
    re.compile(r"\.outerHTML\s*="),
    re.compile(r"document\.write(?:ln)?\s*\("),
    re.compile(r"\beval\s*\("),
    re.compile(r"\bnew\s+Function\s*\("),
    re.compile(r"\bFunction\s*\("),
    re.compile(r"\.setAttribute\s*\(\s*['\"]href['\"]"),
    re.compile(r"\blocation\s*(?:\.href)?\s*="),
    re.compile(r"\.insertAdjacentHTML\s*\("),
)

_SOURCE_TOKENS = (
    "location.hash",
    "location.search",
    "document.url",
    "document.referrer",
    "window.location.hash",
    "window.location.search",
)

_SCRIPT_RE = re.compile(
    r"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL
)
_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE
)


def _sink_fed_by_source(script: str) -> str:
    """Return a short "sink <- source" description, or "".

    Full dataflow analysis needs a JS engine; here a source token
    appearing close to a sink is used as a pragmatic signal that the
    sink's argument is attacker-influenced.
    """
    if not script:
        return ""
    low = script.lower()
    for pattern in _SINK_PATTERNS:
        for match in pattern.finditer(low):
            start = max(0, match.start() - 320)
            end = min(len(low), match.end() + 320)
            window = low[start:end]
            for token in _SOURCE_TOKENS:
                if token in window:
                    return f"{match.group(0).strip()} <- {token}"
    return ""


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


def _probe_urls(url: str, payload: str) -> List[str]:
    """Return (fragment probe, query probe) for ``url``."""
    parts = urlsplit(url)

    fragment_probe = urlunsplit(parts._replace(fragment=payload))

    pairs = parse_qsl(parts.query, keep_blank_values=True)
    param = pairs[0][0] if pairs else "q"
    if pairs:
        new_pairs = [
            (key, payload if key == param else value)
            for key, value in pairs
        ]
    else:
        new_pairs = [(param, payload)]
    query_probe = urlunsplit(parts._replace(
        query=urlencode(new_pairs), fragment="",
    ))
    return [fragment_probe, query_probe]


class DomXssCheck(BaseCheck):
    """Confirms DOM XSS by reflecting a unique marker into a sink."""

    name = "dom-xss"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        marker = "FUSEN_DOM_" + secrets.token_hex(6)
        payload = f'<img src=x onerror="{marker}">'

        # --- 1. Fetch page HTML (1 request) ---------------------------
        try:
            response = await context.request.get(url, timeout=_TIMEOUT_MS)
            html = await response.text()
        except Exception as exc:
            logger.debug("DOM XSS: failed to fetch %s: %s", url, exc)
            return out

        scripts: List[str] = []
        try:
            for match in _SCRIPT_RE.finditer(html or ""):
                body = (match.group(1) or "").strip()
                if body:
                    scripts.append(body)
        except Exception as exc:
            logger.debug("DOM XSS: inline script parse failed: %s", exc)

        sources: List[str] = []
        try:
            for match in _SCRIPT_SRC_RE.finditer(html or ""):
                src = match.group(1)
                if src and src not in sources:
                    sources.append(src)
        except Exception as exc:
            logger.debug("DOM XSS: script src parse failed: %s", exc)

        # --- 2. Fetch external JS (bounded) ---------------------------
        for src in sources[:_MAX_EXTERNAL_SCRIPTS]:
            try:
                js_url = urljoin(url, src)
                js_response = await context.request.get(
                    js_url, timeout=_TIMEOUT_MS,
                )
                scripts.append(await js_response.text())
            except Exception as exc:
                logger.debug(
                    "DOM XSS: failed to fetch script %s: %s", src, exc
                )
                continue

        # --- 3. Detect source -> sink flow ----------------------------
        sink_evidence = ""
        for script in scripts:
            sink_evidence = _sink_fed_by_source(script)
            if sink_evidence:
                break
        if not sink_evidence:
            return out

        # --- 4. Probe the live DOM (2 navigations) --------------------
        for index, probe_url in enumerate(_probe_urls(url, payload)):
            label = "URL fragment" if index == 0 else "query parameter"
            try:
                await page.goto(
                    probe_url,
                    wait_until="domcontentloaded",
                    timeout=_TIMEOUT_MS,
                )
                content = await page.content()
            except Exception as exc:
                logger.debug(
                    "DOM XSS: probe failed for %s: %s", probe_url, exc
                )
                continue

            if not _marker_unescaped(content, marker, "img"):
                continue

            # Capture now, while the probe URL with the reflected marker
            # is on screen. The generic BaseCheck wrapper would otherwise
            # restore the original page first and screenshot the wrong
            # state with only a yellow banner as evidence.
            try:
                poc = await capture_poc_if_enabled(
                    page, self.config,
                    payload=f"{marker} via {label}",
                    label="DOM XSS — unescaped marker",
                )
            except Exception as e:
                logger.debug("DOM XSS: PoC capture failed: %s", e)
                poc = None

            vt = get_vuln_type("dom_xss")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:DOM-XSS",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"JavaScript on this page feeds a browser-controlled "
                    f"source into a DOM sink ({sink_evidence}). A payload "
                    f"supplied via the {label} is reflected into the live "
                    f"DOM as unescaped markup, so it is interpreted as "
                    f"HTML/code rather than inert text."
                ),
                evidence=(
                    f"Sink/source: {sink_evidence}\n"
                    f"Probe: {probe_url}\n"
                    f"Unescaped marker {marker} present in page.content()"
                ),
                evidence_type=EvidenceType.STATIC.value,
                payload=payload,
                field_name=label,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url, probe_url],
                poc_screenshot=poc,
            ))
            break

        # Restore the crawler's page state for subsequent checks.
        try:
            await page.goto(
                url, wait_until="domcontentloaded", timeout=_TIMEOUT_MS,
            )
        except Exception as exc:
            logger.debug("DOM XSS: failed to restore page: %s", exc)

        return out
