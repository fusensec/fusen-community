"""Applies auth to a live browser context.

Call sequence:

  1. ``apply()``  — establish the authenticated session. For
                     form-based logins this navigates, fills, and
                     submits. For cookie/bearer/basic/header, this
                     injects the credentials into the context.
  2. ``verify()`` — confirm that the session is authenticated.
                     Called separately so the caller can decide
                     whether a verification failure should abort
                     the scan.

The context is shared with the crawler. Once ``apply()`` returns,
every subsequent request from every page in the crawl carries the
authenticated session.

Failure modes
-------------
Form login:
  * Wrong credentials   -> success selector absent, URL check fails
  * CSRF token missing  -> no error, form submits without token,
                          most servers reject; success check fails
  * MFA prompt not scripted -> URL stays on MFA page, success
                          check fails

Cookie / bearer / basic / header:
  * Wrong value         -> server rejects, first crawl request
                          redirects to login, success check fails
"""
from __future__ import annotations

import asyncio
import base64
import logging
from typing import Optional

from playwright.async_api import BrowserContext, Page

from core.exceptions import ConfigError

from .config import AuthConfig, LoginConfig
from .steps import StepExecutor

logger = logging.getLogger(__name__)

# AUTH_CLICK_TIMEOUT_SUCCESS: form submit click/press can time
# out after the login already navigated. Timeout + URL changed
# (or intermediate title) = continue; success poll verifies.
# Timeout + URL unchanged = re-raise.
_SUBMIT_MIN_TIMEOUT_MS = 15000


def _is_submit_timeout_error(e: object) -> bool:
    name = type(e).__name__.lower()
    return "timeout" in name or "timeout" in str(e).lower()[:200]


async def _submit_click_press_tolerating_nav(page, kind, selector,
                                             key=None,
                                             timeout_ms=15000):
    before = ""
    try:
        before = page.url or ""
    except Exception:
        pass
    timeout = max(int(timeout_ms or 0), _SUBMIT_MIN_TIMEOUT_MS)
    try:
        if kind == "click":
            await page.click(selector, timeout=timeout,
                             no_wait_after=True)
        else:
            await page.press(selector, key, timeout=timeout,
                             no_wait_after=True)
    except Exception as e:
        if not _is_submit_timeout_error(e):
            raise
        after = ""
        try:
            after = page.url or ""
        except Exception:
            pass
        navigated = bool(after) and after != before
        if not navigated:
            try:
                title = await _auth_page_title(page)
                navigated = _auth_title_is_intermediate(title)
            except Exception:
                navigated = False
        if not navigated:
            raise
        logger.info(
            "Auth submit %s %r timed out but browser moved "
            "%r -> %r; continuing, success check will verify",
            kind, selector, before, after,
        )


# success-strip-helpers: whitespace/zero-width chars pasted into a
# success URL or selector must not fail auth verification when the
# login actually reached the success page.
_ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\ufeff"


def _clean_success_url(value) -> str:
    """Remove all whitespace/zero-width chars from a URL fragment."""
    return "".join(
        ch for ch in str(value or "")
        if not ch.isspace() and ch not in _ZERO_WIDTH_CHARS
    )


def _clean_success_selector(value) -> str:
    """Strip a selector's ends and remove zero-width chars."""
    return "".join(
        ch for ch in str(value or "") if ch not in _ZERO_WIDTH_CHARS
    ).strip()

# RECORDED_CLICK_NAV_FIX
def _short_auth_error(e: object, limit: int = 300) -> str:
    text = " ".join(str(e).split()).split("Call log:")[0].strip()
    return text[: limit - 1].rstrip() + "\u2026" if len(text) > limit else text



# AUTH_VERIFY_RETRY: slow login redirects (intermediate POST
# endpoints such as /doLogin) must not be judged as wrong
# credentials. Poll up to 60s; fail fast only when the page is
# stable back on a login/signin URL (genuine rejection).
_AUTH_VERIFY_TIMEOUT_S = 60.0
_AUTH_LOGIN_STABLE_S = 15.0
_AUTH_POLL_S = 0.5
_AUTH_INTERMEDIATE_HINTS = (
    "dologin", "authenticate", "callback", "sso", "submit",
    "/auth/",
)
_AUTH_LOGIN_HINTS = ("login", "signin", "sign-in")


# AUTH_LOADING_TITLE: while the browser loads an intermediate POST
# endpoint, page.url still shows the login page and only the title
# ('Loading https://.../doLogin') reveals the redirect in flight.
# Such a title is intermediate, never wrong credentials.
async def _auth_page_title(page) -> str:
    """Best-effort page title; '' on error/timeout (1s bound)."""
    try:
        result = page.title()
        if hasattr(result, "__await__"):
            result = await asyncio.wait_for(result, timeout=1)
        return str(result or "")
    except Exception:
        return ""


def _auth_title_is_intermediate(title: str) -> bool:
    low = (title or "").lower()
    return any(h in low for h in _AUTH_INTERMEDIATE_HINTS)


async def _auth_wait_domcontentloaded(page) -> None:
    """Short best-effort wait so a pending navigation progresses."""
    wait = getattr(page, "wait_for_load_state", None)
    if wait is None:
        return
    try:
        result = wait("domcontentloaded", timeout=1000)
        if hasattr(result, "__await__"):
            await asyncio.wait_for(result, timeout=1.5)
    except Exception:
        pass


async def _wait_success_url(page, needle: str) -> bool:
    """Poll until ``needle`` is in the URL (60s budget)."""
    loop = asyncio.get_event_loop()
    deadline = loop.time() + _AUTH_VERIFY_TIMEOUT_S
    login_since = None
    logged_intermediate = False
    while True:
        url = page.url or ""
        if needle and needle in url:
            return True
        low = url.lower()
        intermediate = any(h in low for h in _AUTH_INTERMEDIATE_HINTS)
        loginish = (
            any(h in low for h in _AUTH_LOGIN_HINTS)
            and not intermediate
        )
        if loginish:
            # AUTH_LOADING_TITLE: URL still on login but the
            # title may show an intermediate endpoint loading;
            # that resets the login-stable timer (see helpers).
            _title = await _auth_page_title(page)
            if _auth_title_is_intermediate(_title):
                intermediate = True
                loginish = False
                if not logged_intermediate:
                    logger.info(
                        "Auth: waiting on intermediate login "
                        "title %r",
                        " ".join(_title.split())[:120],
                    )
                    logged_intermediate = True
                await _auth_wait_domcontentloaded(page)
        now = loop.time()
        if intermediate and not logged_intermediate:
            logger.info(
                "Auth: waiting on intermediate login endpoint %s",
                url,
            )
            logged_intermediate = True
        if loginish:
            if login_since is None:
                login_since = now
            elif now - login_since >= _AUTH_LOGIN_STABLE_S:
                return False
        else:
            login_since = None
        if now >= deadline:
            return False
        # AUTH_VERIFY_RETRY_V2: drive navigation events too;
        # page.url alone may not change until wait_for_url
        # observes the redirect.
        _wait_url = getattr(page, 'wait_for_url', None)
        if _wait_url is not None and needle and not any(
            c in needle for c in '*?[]'
        ):
            try:
                await _wait_url(f'**{needle}**', timeout=1000)
            except Exception:
                pass
        await asyncio.sleep(_AUTH_POLL_S)


class Authenticator:
    """Applies an ``AuthConfig`` to a Playwright context."""

    def __init__(self, config: AuthConfig) -> None:
        if not config.is_configured():
            raise ConfigError("Authenticator requires a configured AuthConfig.")
        self.config = config
        # success-strip-normalize: clean success indicators and
        # steps even when the config bypassed the parser (GUI payload
        # built directly, programmatic construction).
        _login = getattr(config, "login", None)
        if _login is not None:
            _login.success_url_contains = _clean_success_url(
                getattr(_login, "success_url_contains", "")
            )
            _login.success_selector = _clean_success_selector(
                getattr(_login, "success_selector", "")
            )
            for _step in getattr(_login, "steps", []) or []:
                if getattr(_step, "type", "") in ("expect_url", "navigate"):
                    _step.url = _clean_success_url(getattr(_step, "url", ""))
                if getattr(_step, "selector", ""):
                    _step.selector = _clean_success_selector(_step.selector)
        self._executor = StepExecutor()

    # ----------------------------------------------------------------
    async def apply(
        self, page: Page, context: BrowserContext,
    ) -> None:
        """Establish the authenticated session."""
        t = self.config.type
        if t == "form":
            await self._apply_form(page)
        elif t == "recorded":
            await self._apply_recorded(page)
        elif t == "cookie":
            await self._apply_cookie(context)
        elif t == "bearer":
            await self._apply_bearer(context)
        elif t == "basic":
            await self._apply_basic(context)
        elif t == "header":
            await self._apply_header(context)
        else:
            raise ConfigError(f"Unhandled auth type: {t}")

    # ----------------------------------------------------------------
    async def verify(self, page: Page) -> None:
        """Confirm the session is authenticated.

        Uses the ``login.success`` block. If neither indicator is
        set, logs a warning and returns — the scan proceeds, but
        the config author should add a success check.

        Raises ``ConfigError`` if a configured success check fails.
        """
        login = self.config.login
        if self.config.type not in ("form", "recorded") or login is None:
            # For non-form auth we cannot verify without a probe
            # request, which the crawler will perform naturally.
            return

        if login.success_url_contains:
            # AUTH_VERIFY_RETRY: 60s poll, intermediate-safe
            await _wait_success_url(
                page, login.success_url_contains,
            )
            current = page.url
            if login.success_url_contains not in current:
                raise ConfigError(
                    f"Auth verification failed: URL {current!r} "
                    f"does not contain "
                    f"{login.success_url_contains!r}."
                )

        if login.success_selector:
            try:
                await page.wait_for_selector(
                    login.success_selector, timeout=60000,
                )
            except Exception as e:
                raise ConfigError(
                    f"Auth verification failed: selector "
                    f"{login.success_selector!r} not found. {_short_auth_error(e)}"
                ) from e

        if (
            not login.success_url_contains
            and not login.success_selector
        ):
            # Config loading enforces this; defence in depth.
            raise ConfigError(
                "Auth verification failed: no success indicator "
                "configured (success.url_contains is mandatory "
                "for form/recorded auth)."
            )

    # ----------------------------------------------------------------
    async def _apply_recorded(self, page: Page) -> None:
        """Replay recorded steps as the login itself.

        Steps carry navigate/fill/click; the password placeholder was
        substituted at config load and is never logged.
        """
        login = self.config.login
        assert login is not None
        logger.info("Auth: replaying %d recorded login step(s)",
                    len(login.steps))
        await self._executor.run_all(page, login.steps)
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=30000)
        except Exception:
            pass

    # ----------------------------------------------------------------
    async def _apply_form(self, page: Page) -> None:
        login = self.config.login
        assert login is not None

        logger.info("Auth: navigating to %s", login.url)
        await page.goto(login.url, wait_until="domcontentloaded", timeout=30000)

        # Read CSRF token from the page, if configured.
        if login.csrf_selector and login.csrf_field:
            try:
                token = await page.get_attribute(
                    login.csrf_selector, "value",
                )
                if token:
                    login.fields[login.csrf_field] = token
                    logger.debug(
                        "Auth: CSRF token captured into %s",
                        login.csrf_field,
                    )
                else:
                    logger.warning(
                        "Auth: CSRF selector %r matched but had no "
                        "value attribute.",
                        login.csrf_selector,
                    )
            except Exception as e:
                logger.warning(
                    "Auth: could not read CSRF token: %s", e,
                )

        # Fill the fields. We try name=, id=, then the raw selector.
        for field, value in login.fields.items():
            selector = await self._find_field_selector(page, field)
            try:
                await page.fill(selector, value, timeout=10000)
            except Exception as e:
                raise ConfigError(
                    f"Auth: could not fill field {field!r} "
                    f"(selector {selector!r}): {_short_auth_error(e)}"
                ) from e

        # Submit.
        if login.submit_selector:
            await _submit_click_press_tolerating_nav(
                page, "click", login.submit_selector,
                timeout_ms=15000)
        else:
            # Press Enter in the last filled field. Most login forms
            # submit on Enter; those that don't will leave us on the
            # same page and the success check will catch it.
            last_field = list(login.fields)[-1]
            selector = await self._find_field_selector(
                page, last_field,
            )
            await _submit_click_press_tolerating_nav(
                page, "press", selector,
                "Enter", timeout_ms=15000)

        # Give the server a moment.
        try:
            await page.wait_for_load_state(
                "domcontentloaded", timeout=30000,
            )
        except Exception:
            pass

        # Run post-submit scripted steps.
        if login.steps:
            await self._executor.run_all(page, login.steps)

    # ----------------------------------------------------------------
    # Semantic field resolution. Config keys are *roles*, not HTML
    # names: an operator should be able to write `username` /
    # `password` and have the right inputs filled even when the page
    # uses `txtUser`, `loginField`, `pass`, etc.
    # ----------------------------------------------------------------
    _PASSWORD_HINTS = (
        "password", "passwd", "pass", "pwd", "secret",
    )
    _USERNAME_HINTS = (
        "username", "user", "login", "email", "e-mail", "mail",
        "account", "identifier", "userid",
    )

    def _field_role(self, field: str) -> str:
        key = (field or "").lower()
        if any(h in key for h in self._PASSWORD_HINTS):
            return "password"
        if any(h in key for h in self._USERNAME_HINTS):
            return "username"
        return ""

    async def _find_field_selector(
        self, page: Page, field: str,
    ) -> str:
        """Return a selector for ``field``.

        Order of attempts:
          1. literal ``[name=X]`` / ``#X`` / raw selector (backward
             compatible with configs that already name the HTML field);
          2. semantic role detection — password / username inputs
             scoped to the form that contains the password field, then
             page-wide fallbacks.

        This is what makes `fields: {username: u, password: p}` work
        against any login form regardless of its input names.
        """
        exact = [
            f'[name="{field}"]',
            f"#{field}",
            field,
        ]
        for selector in exact:
            try:
                if await page.locator(selector).count() > 0:
                    return selector
            except Exception:
                continue

        role = self._field_role(field)
        if role:
            form = 'form:has(input[type="password"]) '
            if role == "password":
                semantic = [
                    form + 'input[type="password"]:visible',
                    'input[type="password"]:visible',
                    form + 'input[type="password"]',
                    'input[type="password"]',
                    'input[name*="pass" i]:visible',
                ]
            else:
                semantic = [
                    form + 'input[autocomplete="username"]:visible',
                    form + 'input[type="email"]:visible',
                    form + 'input[name*="user" i]:visible',
                    form + 'input[type="text"]:visible',
                    'input[autocomplete="username"]:visible',
                    'input[type="email"]:visible',
                    'input[type="text"]:visible',
                ]
            for selector in semantic:
                try:
                    if await page.locator(selector).count() > 0:
                        logger.info(
                            "Auth: resolved %r (%s) to %s",
                            field, role, selector,
                        )
                        return selector
                except Exception:
                    continue

        logger.warning(
            "Auth: no selector matched field %r; using "
            "[name=%r] anyway.", field, field,
        )
        return f'[name="{field}"]'

    # ----------------------------------------------------------------
    async def _apply_cookie(self, context: BrowserContext) -> None:
        cookies = [c.to_playwright() for c in self.config.cookies]
        logger.info("Auth: injecting %d cookie(s)", len(cookies))
        await context.add_cookies(cookies)

    async def _apply_bearer(self, context: BrowserContext) -> None:
        header_name = self.config.header_name or "Authorization"
        value = self.config.bearer_token
        if not value.lower().startswith("bearer "):
            value = f"Bearer {value}"
        logger.info(
            "Auth: setting %s header", header_name,
        )
        await context.set_extra_http_headers({
            header_name: value,
        })

    async def _apply_basic(self, context: BrowserContext) -> None:
        raw = (
            f"{self.config.basic_username}:"
            f"{self.config.basic_password}"
        ).encode("utf-8")
        token = base64.b64encode(raw).decode("ascii")
        logger.info("Auth: setting Authorization: Basic")
        await context.set_extra_http_headers({
            "Authorization": f"Basic {token}",
        })

    async def _apply_header(self, context: BrowserContext) -> None:
        logger.info(
            "Auth: setting %d custom header(s)",
            len(self.config.headers),
        )
        await context.set_extra_http_headers(
            dict(self.config.headers)
        )