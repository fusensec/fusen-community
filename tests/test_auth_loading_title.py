"""Auth loading-title regression tests (AUTH_LOADING_TITLE).

Recorded normal on testfire failed both attempts with final URL
login.jsp but title 'Loading https://testfire.net/doLogin': the
browser was still loading the intermediate POST endpoint, yet the
15s login-stable fail-fast judged it wrong credentials. An
intermediate title must reset that timer and keep polling to the
60s budget; a stable plain login title must still fail fast.

Every stub installed in sys.modules is restored afterwards, so
collecting this file with the other auth tests works in any order.
"""
import asyncio
import importlib.util
import sys
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ConfigError(Exception):
    pass


def _install_stubs():
    """Install heavy-import stubs; return a restore callable."""
    saved = dict(sys.modules)

    def _stub(name, **attrs):
        mod = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        sys.modules[name] = mod
        return mod

    _stub("playwright")
    _stub(
        "playwright.async_api",
        Page=object, BrowserContext=object, Browser=object,
        Playwright=object, Request=object, Response=object,
        async_playwright=None,
    )
    _stub("core")
    _stub("core.exceptions", ConfigError=ConfigError)
    _stub("yaml", safe_load=lambda *a, **k: {})
    pkg = _stub("authpkg")
    pkg.__path__ = []
    _stub("authpkg.config", AuthConfig=object, LoginConfig=object)

    def restore():
        for name in list(sys.modules):
            if name not in saved:
                del sys.modules[name]
            elif sys.modules[name] is not saved[name]:
                sys.modules[name] = saved[name]

    return restore


def _load(mod_name, rel_path):
    spec = importlib.util.spec_from_file_location(
        mod_name, ROOT / rel_path
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_restore = _install_stubs()
try:
    steps = _load("authpkg.steps", "dast/auth/steps.py")
    authenticator = _load(
        "authpkg.authenticator", "dast/auth/authenticator.py"
    )
finally:
    _restore()
# Fast polls in tests; production values are 60s/15s/0.5s. The
# login-stable window (0.3s) is shorter than the simulated
# loading-title period (0.8s), so these tests fail without the
# title check and pass with it.
authenticator._AUTH_VERIFY_TIMEOUT_S = 5.0
authenticator._AUTH_LOGIN_STABLE_S = 0.3
authenticator._AUTH_POLL_S = 0.05
steps._EXPECT_URL_TIMEOUT_S = 5.0
steps._EXPECT_LOGIN_STABLE_S = 0.3
steps._EXPECT_POLL_S = 0.05

LOGIN = "https://testfire.net/login.jsp"
BANK = "https://testfire.net/bank/main.jsp"
LOADING = "Loading https://testfire.net/doLogin"


class LoadingPage:
    """URL stays on login, title shows doLogin loading, then bank."""

    def __init__(self, bank_after=0.8, title=LOADING):
        self._start = time.monotonic()
        self._bank_after = bank_after
        self._title = title

    @property
    def _at_bank(self):
        return (
            self._bank_after is not None
            and time.monotonic() - self._start >= self._bank_after
        )

    @property
    def url(self):
        return BANK if self._at_bank else LOGIN

    async def title(self):
        return "Altoro Mutual" if self._at_bank else self._title

    async def wait_for_url(self, pattern, timeout=None):
        await asyncio.sleep(0.01)
        if "/bank/main.jsp" not in self.url:
            raise TimeoutError("not yet")

    async def wait_for_load_state(self, state, timeout=None):
        await asyncio.sleep(0.01)


class BrokenTitlePage(LoadingPage):
    async def title(self):
        raise RuntimeError("title unavailable")


def run(coro):
    return asyncio.run(coro)


def test_expect_url_loading_title_then_bank_succeeds():
    page = LoadingPage()
    step = steps.StepConfig(
        type="expect_url", url="/bank/main.jsp", timeout_ms=5000
    )
    run(steps.StepExecutor()._run_one(page, step))


def test_success_poll_loading_title_then_bank_succeeds():
    page = LoadingPage()
    ok = run(
        authenticator._wait_success_url(page, "/bank/main.jsp")
    )
    assert ok is True


def test_stable_login_title_still_fails_fast():
    # Wrong credentials: login URL + plain login title, no bank.
    page = LoadingPage(bank_after=None, title="Altoro Mutual Login")
    start = time.monotonic()
    ok = run(
        authenticator._wait_success_url(page, "/bank/main.jsp")
    )
    assert ok is False
    assert time.monotonic() - start < 2.0


def test_expect_url_stable_login_title_fails():
    page = LoadingPage(bank_after=None, title="Altoro Mutual Login")
    step = steps.StepConfig(
        type="expect_url", url="/bank/main.jsp", timeout_ms=100
    )
    try:
        run(steps.StepExecutor()._run_one(page, step))
    except ConfigError as e:
        assert "within 60s" in str(e)
    else:
        raise AssertionError("expect_url should have failed")


def test_broken_title_is_ignored():
    # title() raising must not crash the poll; wrong-creds page
    # still fails via the login-stable path.
    page = BrokenTitlePage(bank_after=None)
    ok = run(
        authenticator._wait_success_url(page, "/bank/main.jsp")
    )
    assert ok is False
