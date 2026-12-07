"""Detect WAF presence at scan start.

Three sequential phases, any of which can return a positive:

  1. **Passive headers** - one navigation to the target root. The
     ``Server`` header and WAF-identifying headers (``cf-ray``,
     ``x-azure-ref``, ``x-iinfo``, ...) are inspected.

  2. **Passive cookies** - the cookie jar from the same navigation
     is inspected for WAF-set cookies (``cf_clearance``,
     ``incap_ses``, ``_abck``, ...).

  3. **Active probe** - one request with a combined XSS + SQLi
     payload in a query parameter. WAFs that are silent on the
     initial page load (AWS WAF, Azure Front Door, Fastly, Google
     Cloud Armor, ModSecurity in CRS) still respond to a
     request that trips a rule: a block page, a 4xx with a
     block-page body, or a WAF-identifying header on the block
     response.

Signatures come from ``dast.injectors.page_context`` so the three
sources stay in lockstep with the per-page probe.

Never raises - a failed probe returns ``(False, "")``.
"""
from __future__ import annotations

import logging
from typing import Any, Tuple
from urllib.parse import quote, urlparse

logger = logging.getLogger(__name__)


# Combined XSS + SQLi trigger. Percent-encoded so the server
# receives the plaintext payload after URL decoding; WAFs inspect
# the decoded form.
_PROBE_PAYLOAD = "<script>alert(1)</script>' OR '1'='1"

# Body hints that appear in a security block page but not in a
# normal application error. Used only to disambiguate 4xx
# responses that don't match a named block-page signature.
_GENERIC_BLOCK_HINTS = (
    "blocked", "denied", "forbidden", "rejected",
    "not acceptable", "security policy", "firewall",
    "web application", "waf",
)

# Status codes commonly returned by a WAF block. Not a signal by
# itself (the app might 403 on its own), only used with a body hint
# or a block-page signature.
_BLOCK_STATUS_CODES = frozenset(
    {403, 406, 418, 419, 429, 501, 503}
)


async def detect_waf(
    bm: Any, target_url: str,
) -> Tuple[bool, str]:
    """Return ``(waf_detected, waf_name)``. Never raises."""
    try:
        from dast.injectors.page_context import (
            _WAF_BLOCK_PAGE_SIGNATURES,
            _WAF_COOKIE_SIGNATURES,
            _WAF_HEADER_SIGNATURES,
            _WAF_SERVER_SIGNATURES,
        )
    except ImportError as e:
        logger.debug("WAF probe: signatures unavailable (%s)", e)
        return False, ""

    # --- Phase 1: one navigation, capture Server + WAF headers --
    response = None
    try:
        response = await bm.page.goto(
            target_url,
            wait_until="domcontentloaded",
            timeout=15000,
        )
    except Exception as e:
        logger.debug("WAF probe navigation failed: %s", e)

    headers_lower: dict[str, str] = {}
    if response is not None:
        try:
            all_headers = await response.all_headers()
            headers_lower = {k.lower(): v for k, v in all_headers.items()}
        except Exception:
            pass

    # Signal 1a: WAF-identifying headers
    for sig, name in _WAF_HEADER_SIGNATURES.items():
        if sig in headers_lower:
            logger.debug(
                "WAF probe: header %r matched %s", sig, name,
            )
            return True, name

    # Signal 1b: Server header
    server = headers_lower.get("server", "").lower()
    for sig, name in _WAF_SERVER_SIGNATURES.items():
        if sig in server:
            logger.debug(
                "WAF probe: Server header %r matched %s",
                server, name,
            )
            return True, name

    # --- Phase 2: cookies set by the WAF -----------------------
    cookies = []
    try:
        cookies = await bm.context.cookies()
    except Exception:
        pass
    cookie_names = {(c.get("name") or "").lower() for c in cookies}
    for sig, name in _WAF_COOKIE_SIGNATURES.items():
        if any(sig in cn for cn in cookie_names):
            logger.debug(
                "WAF probe: cookie %r matched %s", sig, name,
            )
            return True, name

    # --- Phase 3: active probe ---------------------------------
    return await _active_probe(
        bm, target_url,
        _WAF_HEADER_SIGNATURES,
        _WAF_BLOCK_PAGE_SIGNATURES,
    )


async def _active_probe(
    bm: Any,
    target_url: str,
    header_signatures: dict[str, str],
    block_page_signatures: dict[str, str],
) -> Tuple[bool, str]:
    """One request with a payload designed to trip a WAF rule."""
    parsed = urlparse(target_url)
    sep = "&" if parsed.query else "?"
    probe_url = (
        f"{target_url}{sep}__waf_probe="
        f"{quote(_PROBE_PAYLOAD, safe='')}"
    )

    try:
        resp = await bm.context.request.get(
            probe_url,
            timeout=8000,
            max_redirects=0,
        )
    except Exception as e:
        logger.debug("WAF active probe failed: %s", e)
        return False, ""

    # --- Headers on the probe response ------------------------
    try:
        resp_headers = {
            k.lower(): v for k, v in (resp.headers or {}).items()
        }
    except Exception:
        resp_headers = {}
    for sig, name in header_signatures.items():
        if sig in resp_headers:
            logger.debug(
                "WAF probe (active): header %r matched %s",
                sig, name,
            )
            return True, name

    # --- Body ------------------------------------------------
    try:
        body = (await resp.text())[:8000].lower()
    except Exception:
        body = ""

    for sig, name in block_page_signatures.items():
        if sig in body:
            logger.debug(
                "WAF probe (active): body %r matched %s",
                sig, name,
            )
            return True, name

    # --- 4xx with a generic block-page hint -------------------
    if resp.status in _BLOCK_STATUS_CODES:
        if any(h in body for h in _GENERIC_BLOCK_HINTS):
            logger.debug(
                "WAF probe (active): status %d with block-page "
                "hint matched generic WAF",
                resp.status,
            )
            return True, "generic"

    return False, ""