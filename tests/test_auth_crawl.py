"""Authenticated crawl seeding / logout / form-dedupe tests."""
import asyncio
from types import SimpleNamespace

from dast.browser.crawler import (
    Crawler, build_auth_seeds, is_logout_url, auth_area_prefix,
)


def test_auth_seeds_landing_first():
    seeds = build_auth_seeds(
        "http://testfire.net/bank/main.jsp",
        "http://testfire.net",
        "/bank/main.jsp",
    )
    assert seeds[0] == "http://testfire.net/bank/main.jsp"
    assert "http://testfire.net" in seeds[-1] or seeds[-1].endswith("/")


def test_logout_detection():
    assert is_logout_url("http://x.test/bank/logout.jsp")
    assert is_logout_url("http://x.test/sign-out")
    assert not is_logout_url("http://x.test/bank/main.jsp")


def test_auth_prefix():
    assert auth_area_prefix("http://x.test/bank/main.jsp") == "/bank/"
    assert auth_area_prefix("http://x.test/") == ""


class _Resp:
    status = 200


class _Page:
    def __init__(self, links_by_url):
        self.links_by_url = links_by_url
        self.url = ""

    async def goto(self, url, **kw):
        self.url = url
        return _Resp()

    async def wait_for_load_state(self, *a, **kw):
        return None

    async def title(self):
        return "T"

    async def evaluate(self, script, arg=None):
        if "password" in script:
            return 0
        if "forms:" in script:
            return {"forms": 0, "inputs": 0, "scripts": 0, "links": 0}
        if "a[href]" in script:
            return self.links_by_url.get(self.url, [])
        return None


def _crawl(monkeypatch, links_by_url, **kw):
    cfg = SimpleNamespace(
        target_max_pages=6, target_max_depth=5, max_per_template=10,
        navigation_timeout=1000, spa_render_wait_ms=0,
        scan_max_duration_ms=600000, prioritize_pages=True,
    )
    crawler = Crawler(SimpleNamespace(page=_Page(links_by_url)), cfg)
    for name in ("_discover_hidden_urls", "_drain_xhr", "_drain_requests",
                 "_restore_page", "_click_forms_and_capture",
                 "_click_intent_button_and_capture"):
        async def noop(*a, _n=name, **k):
            return [] if _n == "_discover_hidden_urls" else False
        monkeypatch.setattr(crawler, name, noop)

    async def run():
        return [p async for p in crawler.crawl(
            "http://x.test/", "x.test", None, **kw)]
    return crawler, asyncio.run(run())


def test_authenticated_crawl_starts_at_landing_and_skips_logout(monkeypatch):
    links = {
        "http://x.test/bank/main.jsp": [
            "/bank/transfer.jsp", "/bank/logout.jsp", "/index.jsp"],
        "http://x.test/": ["/index.jsp?content=a", "/login.jsp"],
        "http://x.test/bank/transfer.jsp": ["/bank/main.jsp"],
    }
    crawler, pages = _crawl(
        monkeypatch, links, authenticated=True,
        seed_urls=["http://x.test/bank/main.jsp", "http://x.test/"])
    urls = [p.url for p in pages]
    assert urls[0] == "http://x.test/bank/main.jsp", urls
    assert "http://x.test/bank/transfer.jsp" in urls[:3], urls
    assert not any("logout" in u for u in urls), urls
    assert crawler.auth_pages_visited >= 2, urls
    assert not crawler.warnings, crawler.warnings


def test_authenticated_no_auth_pages_warns(monkeypatch):
    links = {"http://x.test/": ["/about.html"]}
    crawler, pages = _crawl(
        monkeypatch, links, authenticated=True,
        seed_urls=["http://x.test/"])
    assert any("no authenticated" in w.lower()
               for w in crawler.warnings), crawler.warnings
