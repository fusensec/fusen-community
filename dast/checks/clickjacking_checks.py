"""Clickjacking — confirmed frame-ability, not just a missing header.

``HeaderCheck`` already reports a missing ``X-Frame-Options`` / CSP
``frame-ancestors`` as a MEDIUM "Missing Header" finding. That is
evidence the header is *absent*, not evidence the page can actually
be framed — a CDN, an upstream WAF, or a different CSP delivered
only on some routes can still block framing even when this
particular response has no header. Conversely a header can be
present but malformed in a way browsers ignore.

This check does the real test: embed the page in an iframe and see
whether the browser actually renders it. Playwright can inspect a
cross-origin iframe's content directly via the DevTools protocol —
this is not subject to the same-origin policy that would block
in-page JavaScript from reading ``iframe.contentDocument``, so it
gives a ground-truth answer the header check alone cannot.

Only runs when the page-level header check would already flag this
page (no X-Frame-Options and no CSP frame-ancestors on *this*
response) — framing a page that already sends a correct header is
expected to fail, so there's nothing to confirm.
"""
from __future__ import annotations

import logging
import re
from typing import List, Optional

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

# An iframe whose URL fails to load still "renders" an error document,
# which has body text and a title. Without this guard those error pages
# were reported — and screenshotted — as clickjacking proof.
_ERROR_PAGE_RE = re.compile(
    r"page could not be found|an error has occurred|404 error|"
    r"http\s*404|this site can't be reached|this site can.t be reached|"
    r"web page cannot be displayed|err_name_not_resolved|"
    r"err_connection_refused|err_tunneled|dns_probe_finished",
    re.IGNORECASE,
)


def _text_tokens(text: str) -> set:
    """Distinctive lowercased words used to compare two page bodies."""
    return set(re.findall(r"[a-z]{5,}", (text or "").lower()))


def _is_error_document(title: str, body: str) -> bool:
    return bool(_ERROR_PAGE_RE.search(title or "")) or bool(
        _ERROR_PAGE_RE.search((body or "")[:400])
    )


def _has_frame_protection(headers: dict) -> bool:
    xfo = (headers.get("x-frame-options") or "").strip().lower()
    if xfo in ("deny", "sameorigin"):
        return True
    csp = (headers.get("content-security-policy") or "").lower()
    if "frame-ancestors" in csp:
        # Only "frame-ancestors 'none'" with nothing else, or a
        # list of origins, counts as protection; an *empty*
        # directive value is invalid CSP and browsers ignore it.
        # A simple presence check is good enough here: a crafted
        # bypass of frame-ancestors syntax itself is out of scope
        # for this check (it belongs to header_checks.py's CSP
        # parsing, not here).
        directive = csp.split("frame-ancestors", 1)[1]
        directive = directive.split(";", 1)[0].strip()
        if directive:
            return True
    return False


class ClickjackingCheck(BaseCheck):
    """Confirms a page is actually frameable, not just header-absent."""

    name = "clickjacking"

    # The iframe probe opens a second page and waits for networkidle, so
    # doing it on every crawled URL is disproportionately expensive. The
    # header check already covers every page; confirm a small sample.
    _MAX_PAGES_PER_HOST = 3

    def __init__(self, config):
        super().__init__(config)
        self._pages_seen: dict = {}

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        seen = self._pages_seen.get(target_host, 0)
        if seen >= self._MAX_PAGES_PER_HOST:
            return out
        self._pages_seen[target_host] = seen + 1

        try:
            resp = await context.request.get(
                url, timeout=8000, max_redirects=0,
            )
            headers = {
                k.lower(): v for k, v in resp.headers.items()
            }
        except Exception as e:
            logger.debug("Clickjacking: baseline fetch failed: %s", e)
            return out

        if _has_frame_protection(headers):
            return out

        try:
            real_title = (await page.title() or "").strip()
        except Exception:
            real_title = ""
        try:
            real_body = (await page.evaluate(
                "() => (document.body && document.body.innerText) || ''"
            ) or "").strip()
        except Exception:
            real_body = ""
        real_tokens = _text_tokens(real_body)

        probe_page: Optional[Page] = None
        try:
            probe_page = await context.new_page()
            await probe_page.set_content(
                "<html><body style='margin:0'>"
                f"<iframe id='fusen_cj_target' src='{url}' "
                "style='width:1000px;height:800px;border:0;'>"
                "</iframe></body></html>",
                wait_until="domcontentloaded",
            )
            try:
                await probe_page.wait_for_load_state(
                    "networkidle", timeout=6000,
                )
            except Exception:
                pass
            await probe_page.wait_for_timeout(1200)

            frame = None
            for f in probe_page.frames:
                if f == probe_page.main_frame:
                    continue
                frame = f
                break

            if frame is not None:
                try:
                    frame_title = (
                        await frame.evaluate("() => document.title")
                        or ""
                    ).strip()
                    frame_body = (await frame.evaluate(
                        "() => (document.body && document.body.innerText) "
                        "|| ''"
                    ) or "").strip()
                except Exception:
                    frame_title, frame_body = "", ""

                body_len = len(frame_body)
                rendered = body_len > 30
                title_matches = bool(
                    real_title and frame_title == real_title
                )
                overlap = len(
                    _text_tokens(frame_body) & real_tokens
                ) if real_tokens else 0

                # The frame must actually look like the target page:
                # a 404/error document is not clickjacking evidence.
                is_error = _is_error_document(frame_title, frame_body)
                content_matches = title_matches or (
                    bool(real_tokens) and overlap >= 3
                )
                if is_error:
                    logger.debug(
                        "Clickjacking: framed URL returned an error "
                        "document for %s; not confirmed", url,
                    )
                    content_matches = False

                if rendered and content_matches:
                    poc = await capture_poc_if_enabled(
                        probe_page, self.config,
                        payload=url,
                        label="Clickjacking — cross-origin iframe",
                    )
                    vt = get_vuln_type("clickjacking")
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="DAST:CLICKJACKING-CONFIRMED",
                        category=vt.label,
                        url=url,
                        severity=vt.default_severity,
                        confidence="HIGH",
                        confidence_score=90,
                        cwe=[vt.cwe], owasp=[vt.owasp],
                        description=(
                            "The page has no X-Frame-Options or CSP "
                            "frame-ancestors protection, and an "
                            "embedding test confirms it actually "
                            "renders inside a cross-origin iframe "
                            f"(frame title: {frame_title!r}). An "
                            "attacker page can overlay invisible "
                            "UI and trick a logged-in victim into "
                            "clicking a real control on this page."
                        ),
                        evidence=(
                            f"Framed {url} in a cross-origin page; "
                            f"frame rendered {body_len} chars of "
                            f"body text, title={frame_title!r}"
                        ),
                        evidence_type=EvidenceType.VISUAL.value,
                        mitigation=(
                            "Set X-Frame-Options: DENY (or "
                            "SAMEORIGIN if same-site framing is "
                            "required), or a Content-Security-Policy "
                            "with frame-ancestors 'none' (or an "
                            "explicit allowlist)."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        poc_screenshot=poc,
                    ))
        except Exception as e:
            logger.debug("Clickjacking: frame probe failed: %s", e)
        finally:
            if probe_page is not None:
                try:
                    await probe_page.close()
                except Exception:
                    pass

        return out
