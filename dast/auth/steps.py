"""Scripted browser steps for login flows.

A ``steps`` list lets the auth config script arbitrary browser
interactions after the initial form submit. This is how MFA
prompts, SSO redirects, and OAuth/OIDC consent screens are
handled: the config author writes out the sequence once, and the
scanner replays it before every crawl.

Supported step types:

  fill          fill a field with a value
  click         click a selector
  select        select an option in a dropdown
  check         check a checkbox
  press         press a keyboard key on a field
  navigate      go to a URL
  wait          sleep for a fixed duration
  wait_for      wait for a selector to appear
  expect_url    wait until the page URL contains a string

Each step is a map with a ``type`` and any fields that type needs.
Unknown step types raise ``ConfigError`` at load time, not at
runtime — a typo in a step type should fail the scan before the
browser launches.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, List

from playwright.async_api import Page

from core.exceptions import ConfigError

logger = logging.getLogger(__name__)

# AUTH_CLICK_TIMEOUT_SUCCESS: a login click can succeed (browser
# already on the post-login page) yet Playwright still raises a
# click timeout. Judge by where the browser ended up, not only
# by the click call: timeout + URL changed = continue and let
# expect_url verify; timeout + URL unchanged = real failure.
_CLICK_PRESS_MIN_TIMEOUT_MS = 15000


def _is_click_timeout_error(e: object) -> bool:
    name = type(e).__name__.lower()
    return "timeout" in name or "timeout" in str(e).lower()[:200]


async def _click_press_tolerating_nav(page, kind, selector,
                                      key, timeout_ms) -> None:
    before = ""
    try:
        before = page.url or ""
    except Exception:
        pass
    timeout = max(int(timeout_ms or 0),
                  _CLICK_PRESS_MIN_TIMEOUT_MS)
    try:
        if kind == "click":
            await page.click(selector, timeout=timeout,
                             no_wait_after=True)
        else:
            await page.press(selector, key, timeout=timeout,
                             no_wait_after=True)
    except Exception as e:
        if not _is_click_timeout_error(e):
            raise
        after = ""
        try:
            after = page.url or ""
        except Exception:
            pass
        navigated = bool(after) and after != before
        if not navigated:
            # Title may reveal an intermediate endpoint loading
            # while page.url still shows the login page.
            try:
                title = await _expect_page_title(page)
                navigated = _expect_title_is_intermediate(title)
            except Exception:
                navigated = False
        if not navigated:
            raise
        logger.info(
            "Auth %s %r timed out but browser moved %r -> %r; "
            "continuing, expect_url will verify",
            kind, selector, before, after,
        )
    await _best_effort_nav_wait(page)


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


# RECORDED_CLICK_NAV_FIX: keep auth warnings short (no call-log dump)
def _short_auth_error(e: object, limit: int = 300) -> str:
    text = " ".join(str(e).split())
    # Drop Playwright call log tail if present.
    text = text.split("Call log:")[0].strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "\u2026"
    return text


async def _best_effort_nav_wait(page, timeout_ms: int = 10000) -> None:
    """Bounded wait after a no_wait_after click/press.

    Returns immediately if no navigation is pending; swallows
    timeout so a slow redirect is judged by expect_url / success
    verification (30s), not by the click step itself.
    """
    try:
        await page.wait_for_load_state(
            "domcontentloaded", timeout=timeout_ms,
        )
    except Exception:
        pass


_ENV_PATTERN = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: str) -> str:
    """Expand ${env:NAME} (e.g. recorded password placeholder).

    Raises ConfigError if unset — never type the literal placeholder.
    """
    if "${env:" not in value:
        return value
    def _repl(m):
        resolved = os.environ.get(m.group(1))
        if resolved is None:
            raise ConfigError(
                f"Environment variable {m.group(1)!r} referenced in "
                f"auth steps is not set. Export it before scanning "
                f"(e.g. FUSEN_PASS=... fusen dast ...)."
            )
        return resolved
    return _ENV_PATTERN.sub(_repl, value)


# AUTH_VERIFY_RETRY: expect_url poll budget (seconds)
_EXPECT_URL_TIMEOUT_S = 60.0
_EXPECT_LOGIN_STABLE_S = 15.0
_EXPECT_POLL_S = 0.5

# AUTH_LOADING_TITLE: while the browser loads an intermediate POST
# endpoint, page.url still shows the login page and only the title
# ('Loading https://.../doLogin') reveals the redirect in flight.
# Such a title is intermediate, never wrong credentials.
_EXPECT_INTERMEDIATE_HINTS = (
    "dologin", "authenticate", "callback", "sso", "submit",
    "/auth/",
)


async def _expect_page_title(page) -> str:
    """Best-effort page title; '' on error/timeout (1s bound)."""
    try:
        result = page.title()
        if hasattr(result, "__await__"):
            result = await asyncio.wait_for(result, timeout=1)
        return str(result or "")
    except Exception:
        return ""


def _expect_title_is_intermediate(title: str) -> bool:
    low = (title or "").lower()
    return any(h in low for h in _EXPECT_INTERMEDIATE_HINTS)


async def _expect_wait_domcontentloaded(page) -> None:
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


_STEP_TYPES = {
    "fill", "click", "select", "check", "press",
    "navigate", "wait", "wait_for", "expect_url",
}


@dataclass
class StepConfig:
    type: str = ""
    selector: str = ""
    value: str = ""
    url: str = ""
    key: str = ""
    timeout_ms: int = 5000


def parse_steps(raw: Any, expand_env: bool = True) -> List[StepConfig]:
    """Validate and convert the raw YAML ``steps`` list."""
    if not raw:
        return []
    if not isinstance(raw, list):
        raise ConfigError("auth.login.steps must be a list.")
    out: List[StepConfig] = []
    for i, entry in enumerate(raw, 1):
        if not isinstance(entry, dict):
            raise ConfigError(
                f"auth.login.steps[{i}] must be a map."
            )
        step_type = str(entry.get("type", "")).strip().lower()
        if step_type not in _STEP_TYPES:
            raise ConfigError(
                f"auth.login.steps[{i}].type {step_type!r} is not "
                f"supported. Valid: {', '.join(sorted(_STEP_TYPES))}"
            )
        out.append(StepConfig(
            type=step_type,
            selector=_clean_success_selector(entry.get("selector", "")),
            value=(_expand_env(str(entry.get("value", ""))) if expand_env else str(entry.get("value", ""))),
            url=(_expand_env(str(entry.get("url", ""))) if expand_env else str(entry.get("url", ""))),
            key=str(entry.get("key", "Enter")),
            timeout_ms=max(100, min(int(entry.get("timeout_ms", 5000)), 30000)),
        ))
    # success-strip-parse-steps: clean step urls/selectors
    # regardless of how StepConfig was constructed above
    # (env-expansion wrappers etc. defeated line patching in v1).
    for _step in out:
        if _step.type in ("expect_url", "navigate"):
            _step.url = _clean_success_url(_step.url)
        if _step.selector:
            _step.selector = _clean_success_selector(_step.selector)
    return out


class StepExecutor:
    """Runs a list of steps against a live Playwright page."""

    async def run_all(
        self, page: Page, steps: List[StepConfig],
    ) -> None:
        # AUTH_STEPS_DEADLINE: recorded/form replay cannot hang forever
        try:
            await asyncio.wait_for(self._run_all_inner(page, steps), timeout=120)
        except asyncio.TimeoutError as e:
            raise ConfigError('Auth steps timed out after 120s') from e

    async def _run_all_inner(self, page, steps) -> None:
        for i, step in enumerate(steps, 1):
            logger.debug(
                "Auth step %d/%d: %s selector=%r",
                i, len(steps), step.type, step.selector,
            )
            try:
                await self._run_one(page, step)
            except Exception as e:
                raise ConfigError(
                    f"Auth step {i} ({step.type}) selector={step.selector!r} failed: {_short_auth_error(e)}"
                ) from e

    async def _run_one(self, page: Page, step: StepConfig) -> None:
        if step.type == "fill":
            await page.fill(step.selector, step.value, timeout=step.timeout_ms)

        elif step.type == "click":
            await _click_press_tolerating_nav(
                page, "click", step.selector, None,
                step.timeout_ms)

        elif step.type == "select":
            await page.select_option(step.selector, step.value, timeout=step.timeout_ms)

        elif step.type == "check":
            await page.check(step.selector, timeout=step.timeout_ms)

        elif step.type == "press":
            await _click_press_tolerating_nav(
                page, "press", step.selector, step.key,
                step.timeout_ms)

        elif step.type == "navigate":
            await page.goto(
                _clean_success_url(step.url), wait_until="domcontentloaded", timeout=max(step.timeout_ms, 15000),
            )

        elif step.type == "wait":
            await asyncio.sleep(min(step.timeout_ms, 10000) / 1000)

        elif step.type == "wait_for":
            await page.wait_for_selector(
                step.selector, timeout=step.timeout_ms,
            )

        elif step.type == "expect_url":
            # AUTH_VERIFY_RETRY: poll up to 60s; intermediate
            # POST endpoints (doLogin etc.) never fail early,
            # a page stable back on login for 15s fails fast.
            _target = _clean_success_url(step.url)
            _loop = asyncio.get_event_loop()
            _deadline = _loop.time() + max(
                step.timeout_ms / 1000, _EXPECT_URL_TIMEOUT_S,
            )
            _login_since = None
            _ok = False
            while True:
                _url = page.url or ''
                if _target and _target in _url:
                    _ok = True
                    break
                _low = _url.lower()
                _inter = any(
                    h in _low for h in (
                        'dologin', 'authenticate', 'callback',
                        'sso', 'submit', '/auth/',
                    )
                )
                _loginish = (
                    any(
                        h in _low
                        for h in ('login', 'signin', 'sign-in')
                    )
                    and not _inter
                )
                if _loginish:
                    # AUTH_LOADING_TITLE: URL still on login
                    # but the title may show an intermediate
                    # endpoint loading; that resets the
                    # login-stable timer (see helpers above).
                    _title = await _expect_page_title(page)
                    if _expect_title_is_intermediate(_title):
                        _inter = True
                        _loginish = False
                        await _expect_wait_domcontentloaded(page)
                _now = _loop.time()
                if _loginish:
                    if _login_since is None:
                        _login_since = _now
                    elif _now - _login_since >= _EXPECT_LOGIN_STABLE_S:
                        break
                else:
                    _login_since = None
                if _now >= _deadline:
                    break
                # AUTH_VERIFY_RETRY_V2: drive navigation
                # events too; page.url alone may not change
                # until wait_for_url observes the redirect.
                _wait_url = getattr(page, 'wait_for_url', None)
                if _wait_url is not None and _target and not any(
                    c in _target for c in '*?[]'
                ):
                    try:
                        await _wait_url(
                            f'**{_target}**', timeout=1000,
                        )
                    except Exception:
                        pass
                await asyncio.sleep(_EXPECT_POLL_S)
            if not _ok:
                raise ConfigError(
                    f'expected URL containing {step.url!r} '
                    f'within 60s; current URL {page.url!r}'
                )

        else:
            # parse_steps already validated type, so this is
            # unreachable unless StepConfig is constructed
            # programmatically.
            raise ConfigError(f"Unknown step type: {step.type}")