"""Auth verification retry regression tests.

Slow login redirects (intermediate /doLogin endpoint) must not be
judged as wrong credentials; wrong credentials must still fail
after one whole-auth retry, never loop forever.

AUTH_VERIFY_RETRY_V2: every stub installed in sys.modules is
restored afterwards, so collecting this file together with the
other auth tests works in any order (v1 polluted core/dast and
broke combined collection).
"""
import asyncio
import importlib.util
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ConfigError(Exception):
    pass


def _install_stubs(fake_authenticator=None):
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
    if fake_authenticator is not None:
        _stub("dast")
        _stub("dast.auth", Authenticator=fake_authenticator)

    def restore(keep=()):
        for name in list(sys.modules):
            if name in keep:
                continue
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
    # Loaded modules keep their stub references in globals;
    # sys.modules itself goes back exactly as it was.
    _restore()
# Fast polls in tests; production values are 60s/15s/0.5s.
authenticator._AUTH_VERIFY_TIMEOUT_S = 5.0
authenticator._AUTH_LOGIN_STABLE_S = 0.3
authenticator._AUTH_POLL_S = 0.05
steps._EXPECT_URL_TIMEOUT_S = 5.0
steps._EXPECT_LOGIN_STABLE_S = 0.3
steps._EXPECT_POLL_S = 0.05


class FakePage:
    """URL changes after N reads (slow redirect simulation)."""

    def __init__(self, urls):
        self._urls = list(urls)
        self.reads = 0

    @property
    def url(self):
        self.reads += 1
        idx = min(self.reads - 1, len(self._urls) - 1)
        return self._urls[idx]

    async def title(self):
        return "Fake Title"


def run(coro):
    return asyncio.run(coro)


def test_slow_redirect_dologin_to_bank_succeeds():
    page = FakePage(
        ["http://testfire.net/doLogin"] * 6
        + ["https://testfire.net/bank/main.jsp"]
    )
    ok = run(
        authenticator._wait_success_url(page, "/bank/main.jsp")
    )
    assert ok is True


def test_wrong_credentials_login_stable_fails_fast():
    page = FakePage(["https://testfire.net/login.jsp"])
    ok = run(
        authenticator._wait_success_url(page, "/bank/main.jsp")
    )
    assert ok is False


def test_success_whitespace_still_cleaned():
    # auth-success-strip behaviour must survive this patch.
    if hasattr(authenticator, "_clean_success_url"):
        assert (
            authenticator._clean_success_url(" /bank/main.jsp ")
            == "/bank/main.jsp"
        )


def test_expect_url_slow_redirect_succeeds():
    page = FakePage(
        ["http://testfire.net/doLogin"] * 4
        + ["https://testfire.net/bank/main.jsp"]
    )
    step = steps.StepConfig(
        type="expect_url", url="/bank/main.jsp", timeout_ms=5000
    )
    run(steps.StepExecutor()._run_one(page, step))


def test_expect_url_wrong_credentials_fails():
    page = FakePage(["https://testfire.net/login.jsp"])
    step = steps.StepConfig(
        type="expect_url", url="/bank/main.jsp", timeout_ms=100
    )
    try:
        run(steps.StepExecutor()._run_one(page, step))
    except ConfigError as e:
        assert "within 60s" in str(e)
    else:
        raise AssertionError("expect_url should have failed")


def _browser_manager(fake_authenticator):
    """Load BrowserManager with a fake Authenticator.

    apply_auth imports dast.auth lazily at call time, so the
    dast stubs must stay installed until the returned restore
    callable runs (after the test's apply_auth call).
    """
    restore = _install_stubs(fake_authenticator)
    try:
        bm_mod = _load(
            "browser_manager_under_test",
            "dast/browser/browser_manager.py",
        )
    except Exception:
        restore()
        raise
    # Everything except the lazy dast.auth import can go back now.
    restore(keep=("dast", "dast.auth"))
    bm = bm_mod.BrowserManager.__new__(bm_mod.BrowserManager)

    class Ctx:
        cleared = 0

        async def clear_cookies(self):
            Ctx.cleared += 1

    class Page(FakePage):
        async def goto(self, url, timeout=None):
            pass

    bm._page = Page(["https://testfire.net/login.jsp"])
    bm._context = Ctx()
    return bm, Ctx, restore


def test_whole_auth_retried_once_then_succeeds():
    calls = {"apply": 0}

    class Flaky:
        def __init__(self, cfg):
            pass

        async def apply(self, page, ctx):
            calls["apply"] += 1

        async def verify(self, page):
            if calls["apply"] == 1:
                raise ConfigError("still on /doLogin")

    bm, ctx, restore = _browser_manager(Flaky)
    cfg = types.SimpleNamespace(type="form")
    try:
        run(bm.apply_auth(cfg))
    finally:
        restore()
    assert calls["apply"] == 2
    assert ctx.cleared == 1


def test_wrong_credentials_fail_after_retry_no_loop():
    calls = {"apply": 0}

    class AlwaysBad:
        def __init__(self, cfg):
            pass

        async def apply(self, page, ctx):
            calls["apply"] += 1

        async def verify(self, page):
            raise ConfigError("does not contain /bank/main.jsp")

    bm, _ctx, restore = _browser_manager(AlwaysBad)
    cfg = types.SimpleNamespace(type="recorded")
    try:
        try:
            run(bm.apply_auth(cfg))
        except ConfigError:
            pass
        else:
            raise AssertionError("auth should have failed")
    finally:
        restore()
    assert calls["apply"] == 2
