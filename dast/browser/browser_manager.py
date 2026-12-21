"""Playwright browser lifecycle.

Direct port of the browser setup with two enhancements:

  * The XHR hook now captures ``setRequestHeader`` calls. The
    previous version recorded ``headers: {}`` for every XHR,
    dropping auth tokens, CSRF tokens, and content types. XHR
    replay of an authenticated endpoint failed as a result.
  * A module-level logging note explains the request-capture
    buffer sizes so future maintainers know why the buffer is
    bounded.

Script capture
--------------
A response listener records the URL and body of every ``.js`` /
``.mjs`` / ``.css`` response on the page object under
``page._dast_scripts``.

XHR capture (JS hook)
---------------------
An init script hooks ``fetch()``, ``XMLHttpRequest.open``,
``XMLHttpRequest.setRequestHeader``, and ``XMLHttpRequest.send``.
Every outbound AJAX request is buffered into ``window.__dast_xhr``
including its headers.

Native request capture (Playwright event)
-----------------------------------------
A ``page.on("request")`` listener records every outbound HTTP
request that carries a body — ``fetch``, ``XMLHttpRequest``,
native ``<form>`` POST, iframe POST, etc.

Both sources append into ``page._dast_requests`` (Playwright) and
``window.__dast_xhr`` (JS hook). The crawler drains both.
"""
from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
import time
from typing import Optional

from playwright.async_api import (
    async_playwright, Browser, BrowserContext, Page, Playwright,
    Request, Response,
)

_BROWSER_MISSING_MSG = (
    "Playwright Chromium is not installed for this Python environment. "
    "Fusen requires playwright>=1.61.0 (any OS supported by that "
    "version). Run `<venv>/bin/playwright install chromium` manually, "
    "or allow automatic install with "
    "SCANNER_PLAYWRIGHT_AUTO_INSTALL=true."
)

logger = logging.getLogger(__name__)


_MAX_SCRIPT_BYTES = 4 * 1024 * 1024

_CAPTURED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Buffer caps. Chosen to cover a busy SPA without holding an
# unbounded amount of memory on a long crawl.
_MAX_XHR_PER_PAGE = 200
_MAX_PLAYWRIGHT_REQUESTS_PER_PAGE = 500


# ---------------------------------------------------------------------
# JS hook — fetch / XHR
# ---------------------------------------------------------------------
_XHR_HOOK = """
(() => {
    if (window.__dast_xhr_installed) return;
    window.__dast_xhr_installed = true;
    window.__dast_xhr = [];

    const MAX = 200;

    const _record = (entry) => {
        try {
            if (window.__dast_xhr.length >= MAX) return;
            window.__dast_xhr.push(entry);
        } catch (_) {}
    };

    const _normalize_headers = (h) => {
        const out = {};
        try {
            if (!h) return out;
            if (typeof Headers !== 'undefined' && h instanceof Headers) {
                h.forEach((v, k) => { out[String(k)] = String(v); });
            } else if (Array.isArray(h)) {
                h.forEach(pair => {
                    if (pair && pair.length === 2) {
                        out[String(pair[0])] = String(pair[1]);
                    }
                });
            } else if (typeof h === 'object') {
                for (const k of Object.keys(h)) {
                    out[String(k)] = String(h[k]);
                }
            }
        } catch (_) {}
        return out;
    };

    // --- fetch ---------------------------------------------------
    const _orig_fetch = window.fetch;
    if (typeof _orig_fetch === 'function') {
        window.fetch = function(input, init) {
            try {
                let url = '';
                let method = 'GET';
                let body = null;
                let headers = null;

                if (typeof input === 'string') {
                    url = input;
                } else if (input && typeof input === 'object') {
                    url = input.url || '';
                    if (typeof input.method === 'string') {
                        method = input.method;
                    }
                    if (input.body && typeof input.body === 'string') {
                        body = input.body;
                    }
                    headers = input.headers || null;
                }
                if (init) {
                    if (typeof init.method === 'string') {
                        method = init.method;
                    }
                    if (init.body && typeof init.body === 'string') {
                        body = init.body;
                    }
                    if (init.headers) {
                        headers = init.headers;
                    }
                }

                _record({
                    method: (method || 'GET').toUpperCase(),
                    url: String(url || ''),
                    body: body,
                    headers: _normalize_headers(headers),
                });
            } catch (_) {}
            return _orig_fetch.apply(this, arguments);
        };
    }

    // --- XMLHttpRequest -----------------------------------------
    const _XHR_open = XMLHttpRequest.prototype.open;
    const _XHR_setHeader = XMLHttpRequest.prototype.setRequestHeader;
    const _XHR_send = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function(method, url) {
        try {
            this.__dast_method = String(method || 'GET').toUpperCase();
            this.__dast_url = String(url || '');
            this.__dast_headers = {};
        } catch (_) {}
        return _XHR_open.apply(this, arguments);
    };

    // Capture every setRequestHeader call. Without this hook the
    // recorded XHR has empty headers and any authenticated replay
    // fails because the auth token never reaches the server.
    XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
        try {
            if (!this.__dast_headers) this.__dast_headers = {};
            this.__dast_headers[String(name)] = String(value);
        } catch (_) {}
        return _XHR_setHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function(body) {
        try {
            _record({
                method: this.__dast_method || 'GET',
                url: this.__dast_url || '',
                body: (typeof body === 'string') ? body : null,
                headers: this.__dast_headers || {},
            });
        } catch (_) {}
        return _XHR_send.apply(this, arguments);
    };

    window.__dast_xhr_drain = function() {
        const out = window.__dast_xhr.slice();
        window.__dast_xhr.length = 0;
        return out;
    };
})();
"""


class BrowserManager:
    """Owns the Playwright instance, browser, context, and page."""

    def __init__(self, config) -> None:
        self.config = config
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page] = None

    # ----------------------------------------------------------------
    @staticmethod
    async def _on_dialog(dialog) -> None:
        """Dismiss JS dialogs safely; never let them kill the driver."""
        try:
            await dialog.dismiss()
        except Exception:
            # Page/frame closed before the dialog could be dismissed.
            pass
    # ----------------------------------------------------------------
    async def _launch_chromium(self) -> Browser:
        """Launch Chromium, installing its pinned browser once if absent.

        ``pip install`` installs the Playwright package but not the
        browser binaries. This makes a fresh CLI install self-healing:
        the first DAST run installs the matching browser automatically
        instead of failing with "Executable doesn't exist".
        """
        kwargs = dict(
            headless=self.config.headless_mode,
            slow_mo=self.config.slow_mo,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
            ],
        )
        try:
            return await self._playwright.chromium.launch(**kwargs)
        except Exception as exc:
            if "Executable doesn't exist" not in str(exc):
                raise
            if os.getenv(
                "SCANNER_PLAYWRIGHT_AUTO_INSTALL", "true",
            ).strip().lower() in {"0", "false", "no", "off"}:
                raise RuntimeError(_BROWSER_MISSING_MSG) from exc

            logger.info(
                "Playwright Chromium missing; installing it once "
                "(playwright install chromium).",
            )
            try:
                await asyncio.to_thread(
                    subprocess.run,
                    [sys.executable, "-m", "playwright", "install", "chromium"],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.STDOUT,
                    timeout=600,
                )
            except Exception as install_exc:
                raise RuntimeError(
                    _BROWSER_MISSING_MSG
                    + " Automatic install failed (offline?). Copy the "
                      "browser cache from an online machine into "
                      "~/.cache/ms-playwright/, or run "
                      "`playwright install chromium` manually."
                ) from install_exc
            return await self._playwright.chromium.launch(**kwargs)
    # ----------------------------------------------------------------
    async def launch(self) -> None:
        if self._playwright is None:
            self._playwright = await async_playwright().start()

        if self._browser is None:
            self._browser = await self._launch_chromium()

        if self._context is None:
            self._context = await self._browser.new_context(
                ignore_https_errors=self.config.ignore_https_errors,
                user_agent=self.config.user_agent,
                extra_http_headers={
                    "Accept-Language": self.config.accept_language,
                    "Accept": (
                        "text/html,application/xhtml+xml,"
                        "application/xml;q=0.9,*/*;q=0.8"
                    ),
                },
                viewport={"width": 1280, "height": 720},
            )
            await self._context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', "
                "{ get: () => undefined });"
            )
            await self._context.add_init_script(_XHR_HOOK)
            # JS alert/confirm/prompt dialogs are common on scanned
            # apps. Playwright auto-dismisses them if no handler is
            # registered, but that raises an unhandled rejection in
            # the Node driver when the page has already closed
            # ("Page.handleJavaScriptDialog: Not attached to an active
            # page") and kills the whole scan. Handle them ourselves
            # and ignore the benign "page gone" error.
            self._context.on("dialog", self._on_dialog)

        if self._page is None:
            self._page = await self._context.new_page()
            self._attach_script_capture(self._page)
            self._attach_request_capture(self._page)

    # ----------------------------------------------------------------
    @staticmethod
    def _attach_script_capture(page: Page) -> None:
        """Record ``.js`` / ``.mjs`` / ``.css`` response URLs and
        bodies.
        """
        try:
            setattr(page, "_dast_scripts", [])
            setattr(page, "_dast_bodies", {})
        except Exception:
            return

        async def _on_response(response: Response) -> None:
            try:
                url = response.url or ""
                if not url:
                    return
                lower = url.lower().split("?", 1)[0]
                if not lower.endswith((".js", ".mjs", ".css")):
                    return

                buf = getattr(page, "_dast_scripts", None)
                if buf is None:
                    return
                if url not in buf:
                    buf.append(url)

                bodies = getattr(page, "_dast_bodies", None)
                if bodies is None:
                    return
                if url in bodies:
                    return
                try:
                    raw = await response.body()
                except Exception:
                    return
                if not raw or len(raw) > _MAX_SCRIPT_BYTES:
                    return
                try:
                    text = raw.decode(
                        "utf-8", errors="replace",
                    )
                except Exception:
                    return
                bodies[url] = text[:8192]
            except Exception as e:
                logger.debug("Script capture failed: %s", e)

        def _on_response_sync(response: Response) -> None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            loop.create_task(_on_response(response))

        try:
            page.on("response", _on_response_sync)
        except Exception:
            pass

    # ----------------------------------------------------------------
    @staticmethod
    def _attach_request_capture(page: Page) -> None:
        """Record every outbound HTTP request with a body."""
        try:
            setattr(page, "_dast_requests", [])
        except Exception:
            return

        def _on_request(request: Request) -> None:
            try:
                method = (request.method or "GET").upper()
                if method not in _CAPTURED_METHODS:
                    return

                url = request.url or ""
                if not url:
                    return

                # Safely extract the body. Playwright attempts to
                # decode gzipped or binary bodies as UTF-8, which
                # raises UnicodeDecodeError. Catch it and skip.
                try:
                    body = request.post_data
                except UnicodeDecodeError:
                    logger.debug("Skipping undecodable request body for %s", url)
                    return
                except Exception as e:
                    logger.debug("Failed to read body for %s: %s", url, e)
                    return

                if not body:
                    return

                buf = getattr(page, "_dast_requests", None)
                if buf is None:
                    return
                if len(buf) >= _MAX_PLAYWRIGHT_REQUESTS_PER_PAGE:
                    return

                try:
                    headers = dict(request.headers or {})
                except Exception:
                    headers = {}

                buf.append({
                    "method": method,
                    "url": url,
                    "body": body,
                    "headers": headers,
                })
            except Exception as e:
                logger.debug("Request capture failed: %s", e)

        try:
            page.on("request", _on_request)
        except Exception:
            pass

    # ----------------------------------------------------------------
    @property
    def page(self) -> Page:
        assert self._page is not None, "Browser not launched"
        return self._page

    @property
    def context(self) -> BrowserContext:
        assert self._context is not None, "Browser not launched"
        return self._context

    # ----------------------------------------------------------------
    async def apply_auth(self, auth_config) -> None:
        from dast.auth import Authenticator
        if self._page is None or self._context is None:
            raise RuntimeError(
                "BrowserManager.apply_auth requires a launched "
                "browser with an open page."
            )
        # AUTH_VERIFY_RETRY: slow login redirects made a single
        # attempt flaky (form normal stuck on /doLogin, recorded
        # normal stuck on login.jsp, quick worked). Retry the whole
        # form/recorded auth once with fresh cookies/page; wrong
        # credentials still fail after attempt 2.
        _auth_type = str(
            getattr(auth_config, "type", "") or ""
        ).lower()
        _attempts = 2 if _auth_type in ("form", "recorded") else 1
        _last_exc = None
        for _attempt in range(1, _attempts + 1):
            try:
                authenticator = Authenticator(auth_config)
                await authenticator.apply(
                    self._page, self._context,
                )
                await authenticator.verify(self._page)
                if _attempt > 1:
                    logger.info(
                        "Auth succeeded on attempt %d/%d",
                        _attempt, _attempts,
                    )
                return
            except Exception as _e:
                _last_exc = _e
                _title = ""
                try:
                    _title = await asyncio.wait_for(
                        self._page.title(), timeout=2,
                    )
                except Exception:
                    pass
                logger.warning(
                    "Auth attempt %d/%d failed: final URL %r "
                    "title %r error %s",
                    _attempt, _attempts,
                    getattr(self._page, "url", ""),
                    " ".join(str(_title).split())[:120],
                    " ".join(str(_e).split())[:300],
                )
                if _attempt < _attempts:
                    try:
                        await self._context.clear_cookies()
                    except Exception:
                        pass
                    try:
                        await self._page.goto(
                            "about:blank", timeout=5000,
                        )
                    except Exception:
                        pass
                    await asyncio.sleep(2)
        raise _last_exc

    # ----------------------------------------------------------------
    async def capture_screenshot(self) -> Optional[str]:
        if not self.config.capture_poc_screenshots:
            return None
        if self._page is None:
            return None
        try:
            await self._page.evaluate("window.scrollTo(0, 0)")
            await asyncio.sleep(0.4)
            buffer = await self._page.screenshot(
                type="png", full_page=False,
                animations="disabled",
            )
            import base64
            return base64.b64encode(buffer).decode("ascii")
        except Exception as e:
            logger.warning("Screenshot capture failed: %s", e)
            return None

    # ----------------------------------------------------------------
    async def close(self) -> None:
        for closer in (self._page, self._context, self._browser):
            if closer is not None:
                try:
                    await closer.close()
                except Exception:
                    pass
        self._page = None
        self._context = None
        self._browser = None
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:
                pass
            self._playwright = None