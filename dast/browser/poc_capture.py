"""Capture and validate proof-of-concept screenshots for findings.

Shared by both the injector loop (per-field findings) and the
check loop (per-page findings). Extracted from
``injectors.dynamic_tester`` so both paths produce identical
output — same PNG validation, same size floor, same return
shape.

Every check that produces a visual finding should attach a PoC
screenshot. Not every finding is screenshot-able (a missing
response header has no page state to capture), but for the ones
that are, the screenshot is what turns a claim into evidence.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import uuid
from typing import Optional

from playwright.async_api import Page

logger = logging.getLogger(__name__)


_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_MIN_BYTES = 3_000


def validate_screenshot(
    b64_data: Optional[str],
    min_bytes: int = _MIN_BYTES,
) -> Optional[str]:
    """Return the input if it is a valid PNG payload, else None.

    Three layers of validation: base64 decodes without error, size
    is above the floor, and the decoded bytes start with the PNG
    magic number. Any failure returns None — the finding is still
    recorded, it just does not carry a screenshot.
    """
    if not b64_data:
        return None
    try:
        raw = base64.b64decode(b64_data, validate=False)
    except Exception:
        return None
    if not raw or len(raw) < min_bytes:
        return None
    if not raw.startswith(_PNG_MAGIC):
        return None
    return b64_data


async def capture_poc(page: Page) -> Optional[str]:
    """Capture the current viewport as a validated base64 PNG.

    Returns None on any failure. Callers treat None the same as
    "capture disabled" — the finding is still recorded, just
    without a screenshot.
    """
    try:
        await page.wait_for_load_state(
            "domcontentloaded", timeout=3000,
        )
    except Exception:
        pass
    try:
        await asyncio.sleep(0.4)
    except Exception:
        pass
    try:
        raw = await page.screenshot(
            type="png", full_page=False,
            animations="disabled",
        )
        candidate = base64.b64encode(raw).decode("ascii")
        return validate_screenshot(candidate)
    except Exception as e:
        logger.debug("PoC capture failed: %s", e)
        return None


# Dynamic values never enter the JS source below. They are passed as
# a single JSON-encoded argument to ``page.evaluate`` and parsed with
# JSON.parse in the browser, so quotes/backslashes in a payload or
# label cannot alter the script.
_POC_INJECT_JS = """(jsonArg) => {
    const cfg = JSON.parse(jsonArg);
    const label = String(cfg.label || 'Fusen PoC');
    const payload = String(cfg.payload || '');
    const needle = String(cfg.needle || payload);
    const bannerId = String(cfg.bannerId);

    // Register cleanup state before touching the DOM so a partial
    // failure is still fully undone by the Python ``finally`` block.
    const state = { bannerId: bannerId, restored: [] };
    window.__fusenPocCleanup = state;

    try {
        const banner = document.createElement('div');
        banner.id = bannerId;
        banner.textContent = label + ': ' + payload;
        banner.setAttribute(
            'style',
            'position:fixed;top:0;left:0;z-index:2147483647;' +
            'box-sizing:border-box;max-width:95vw;max-height:35vh;' +
            'overflow:auto;padding:6px 10px;background:#ffeb3b;' +
            'color:#000;border:2px solid #000;' +
            'font:13px/1.4 monospace;white-space:pre-wrap;' +
            'word-break:break-all;'
        );
        const host = document.body || document.documentElement;
        if (host) host.appendChild(banner);

        if (payload || needle) {
            // Prefer the smallest matching elements so the outline
            // lands on the reflected value, not on <body>.
            const candidates = Array.from(
                document.querySelectorAll('body *')
            ).filter(el => el.id !== bannerId).map(el => ({
                el: el,
                len: (el.textContent || '').length,
            })).filter(x => x.len > 0 && x.len < 5000);
            candidates.sort((a, b) => a.len - b.len);

            let highlighted = 0;
            for (const item of candidates) {
                if (highlighted >= 10) break;
                const el = item.el;
                const text = el.textContent || '';
                const hit = (payload && text.includes(payload)) ||
                            (needle && text.includes(needle));
                if (!hit) continue;
                state.restored.push([el, el.style.cssText]);
                el.style.outline = '3px solid #ff00ff';
                el.style.backgroundColor = '#ffeb3b';
                highlighted += 1;
            }
        }
        return state.restored.length;
    } catch (e) {
        return 0;
    }
}"""


_POC_CLEANUP_JS = """(jsonArg) => {
    const state = window.__fusenPocCleanup;
    if (!state) return;
    try {
        if (state.bannerId) {
            const banner = document.getElementById(state.bannerId);
            if (banner) banner.remove();
        }
        for (const entry of state.restored || []) {
            try {
                entry[0].style.cssText = entry[1];
            } catch (e) {}
        }
    } finally {
        try { delete window.__fusenPocCleanup; } catch (e) {}
    }
}"""


async def capture_payload_poc(
    page: Page,
    config,
    payload: Optional[str] = None,
    label: str = "Fusen PoC",
) -> Optional[str]:
    """Capture a PoC screenshot annotated with the payload under test.

    A plain ``capture_poc`` can show an unrelated page state — for
    example a page that no longer contains the injected value after
    a form submission. This helper overlays a high-visibility banner
    naming the payload and outlines up to ten DOM nodes that still
    contain it, so the screenshot proves *what* was sent.

    ``config`` is accepted for symmetry with ``capture_poc_if_enabled``;
    the flag itself is enforced by that caller. The browser is always
    restored to its original DOM/styles in a ``finally`` block.
    """
    if not payload:
        return await capture_poc(page)

    payload_text = str(payload)
    stripped = payload_text.strip()
    # Long OOB payloads rarely appear verbatim in rendered text, so
    # use a short distinctive slice for DOM matching as a fallback.
    needle = stripped[:24] if len(stripped) > 24 else stripped
    if len(needle) < 8:
        needle = stripped
    banner_id = "fusen-poc-" + uuid.uuid4().hex
    json_arg = json.dumps({
        "label": label,
        "payload": payload_text,
        "needle": needle,
        "bannerId": banner_id,
    })

    try:
        try:
            await page.evaluate(_POC_INJECT_JS, json_arg)
        except Exception as e:
            logger.debug("PoC payload overlay injection failed: %s", e)
        return await capture_poc(page)
    finally:
        try:
            await page.evaluate(_POC_CLEANUP_JS, json_arg)
        except Exception as e:
            logger.debug("PoC payload overlay cleanup failed: %s", e)


async def capture_poc_if_enabled(
    page: Page,
    config,
    payload: Optional[str] = None,
    label: Optional[str] = None,
) -> Optional[str]:
    """Respect the ``capture_poc_screenshots`` config flag.

    Checks call this instead of ``capture_poc`` directly so a scan
    with screenshots disabled stays disabled — same behavior the
    injector loop has via ``DynamicTester._capture_poc``.

    ``payload``/``label`` are optional so existing two-argument
    callers keep working unchanged. When a payload is supplied the
    screenshot is annotated with it instead of being whatever page
    state happens to be visible.
    """
    if not getattr(config, "capture_poc_screenshots", True):
        return None
    if payload:
        return await capture_payload_poc(
            page,
            config,
            payload=payload,
            label=label or "Fusen PoC",
        )
    return await capture_poc(page)
