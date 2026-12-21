"""Recorded-auth click navigation regression tests (stub page)."""
from __future__ import annotations

import asyncio

from dast.auth.steps import StepConfig, StepExecutor, _short_auth_error


class _Page:
    def __init__(self):
        self.url = "https://example.test/login.jsp"
        self.clicks = []
        self.presses = []
        self.waits = []

    async def click(self, selector, **kwargs):
        self.clicks.append((selector, kwargs))
        # Navigation is slow: URL only changes later, in expect_url.
        self._pending = "https://example.test/bank/main.jsp"

    async def press(self, selector, key, **kwargs):
        self.presses.append((selector, key, kwargs))

    async def fill(self, selector, value, **kwargs):
        pass

    async def wait_for_load_state(self, state, timeout=None):
        self.waits.append((state, timeout))

    async def wait_for_url(self, pattern, timeout=None):
        # AUTH_VERIFY_RETRY_V2: expect_url polls wait_for_url
        # with short timeouts now, not one 30s wait.
        assert timeout is not None and timeout >= 500, timeout
        # Simulate slow redirect completing within the 30s budget.
        await asyncio.sleep(0)
        self.url = getattr(self, "_pending", self.url)
        assert "bank/main.jsp" in self.url


def test_click_no_wait_after_then_expect_url_slow_nav():
    page = _Page()
    steps = [
        StepConfig(type="fill", selector="#uid", value="u"),
        StepConfig(type="click", selector='input[name="btnSubmit"]'),
        StepConfig(type="expect_url", url="/bank/main.jsp"),
    ]
    asyncio.run(StepExecutor().run_all(page, steps))
    assert page.clicks[0][1].get("no_wait_after") is True
    assert page.url.endswith("/bank/main.jsp")


def test_press_enter_no_wait_after():
    page = _Page()
    steps = [StepConfig(type="press", selector="#passw", key="Enter")]
    asyncio.run(StepExecutor().run_all(page, steps))
    assert page.presses[0][2].get("no_wait_after") is True


def test_short_auth_error_truncates_call_log():
    err = Exception(
        "Page.click: Timeout 5000ms exceeded. Call log: "
        + "- waiting for locator " * 100
    )
    out = _short_auth_error(err)
    assert "Call log" not in out
    assert len(out) <= 300
