"""Recorded click timeout-on-success tests.

pentest-ground DVWA: click input[name="Login"] raised
Page.click Timeout 5000ms although the browser was already on
/index.php (logged in). Timeout after navigation must continue
to expect_url; timeout with unchanged URL must still fail.
Stubs restored afterwards (combined collection safe).
"""
import asyncio
import importlib.util
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ConfigError(Exception):
    pass


def _install_stubs():
    saved = dict(sys.modules)

    def _stub(name, **attrs):
        mod = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        sys.modules[name] = mod
        return mod

    _stub("playwright")
    _stub("playwright.async_api", Page=object,
          BrowserContext=object, Browser=object,
          Playwright=object, Request=object, Response=object,
          async_playwright=None)
    _stub("core")
    _stub("core.exceptions", ConfigError=ConfigError)
    _stub("yaml", safe_load=lambda *a, **k: {})
    pkg = _stub("authpkg2")
    pkg.__path__ = []
    _stub("authpkg2.config", AuthConfig=object,
          LoginConfig=object)

    def restore():
        for name in list(sys.modules):
            if name not in saved:
                del sys.modules[name]
            elif sys.modules[name] is not saved[name]:
                sys.modules[name] = saved[name]

    return restore


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_restore = _install_stubs()
try:
    steps = _load("authpkg2.steps", "dast/auth/steps.py")
    authenticator = _load("authpkg2.authenticator",
                          "dast/auth/authenticator.py")
finally:
    _restore()

LOGIN = "https://pentest-ground.com:4280/login.php"
INDEX = "https://pentest-ground.com:4280/index.php"


class Page:
    def __init__(self, mode):
        self.mode = mode
        self.url = LOGIN
        self.calls = []

    async def click(self, selector, **kw):
        self.calls.append(("click", selector, kw))
        if self.mode == "timeout_nav":
            self.url = INDEX
            raise TimeoutError(
                "Page.click: Timeout 5000ms exceeded")
        if self.mode == "timeout_stay":
            raise TimeoutError(
                "Page.click: Timeout 5000ms exceeded")
        self.url = INDEX

    async def press(self, selector, key, **kw):
        self.calls.append(("press", selector, kw))
        if self.mode == "timeout_nav":
            self.url = INDEX
            raise TimeoutError(
                "Page.press: Timeout 5000ms exceeded")
        self.url = INDEX

    async def title(self):
        return "Welcome :: DVWA"

    async def wait_for_load_state(self, *a, **kw):
        pass

    async def wait_for_url(self, pattern, timeout=None):
        if "/index.php" not in self.url:
            raise TimeoutError("wait_for_url timeout")


def _run(page, step_list):
    asyncio.run(steps.StepExecutor().run_all(page, step_list))


def test_click_timeout_after_navigation_succeeds():
    page = Page("timeout_nav")
    _run(page, [
        steps.StepConfig(type="click",
                         selector='input[name="Login"]'),
        steps.StepConfig(type="expect_url", url="/index.php"),
    ])
    assert page.url == INDEX
    assert page.calls[0][2]["timeout"] >= 15000
    assert page.calls[0][2].get("no_wait_after") is True


def test_press_timeout_after_navigation_succeeds():
    page = Page("timeout_nav")
    _run(page, [
        steps.StepConfig(type="press", selector="#password",
                         key="Enter"),
        steps.StepConfig(type="expect_url", url="/index.php"),
    ])
    assert page.url == INDEX


def test_click_timeout_unchanged_url_fails():
    page = Page("timeout_stay")
    try:
        _run(page, [steps.StepConfig(
            type="click", selector='input[name="Login"]')])
    except Exception as e:
        assert "Timeout" in str(e)
    else:
        raise AssertionError("expected timeout failure")


def test_normal_click_timeout_floor():
    page = Page("ok")
    _run(page, [
        steps.StepConfig(type="click",
                         selector='input[name="Login"]',
                         timeout_ms=5000),
        steps.StepConfig(type="expect_url", url="/index.php"),
    ])
    assert page.calls[0][2]["timeout"] >= 15000


def test_form_submit_click_timeout_after_navigation():
    page = Page("timeout_nav")
    asyncio.run(
        authenticator._submit_click_press_tolerating_nav(
            page, "click", 'input[name="Login"]',
            timeout_ms=15000))
    assert page.url == INDEX
