"""Verify URL normalization and dedup helpers."""
import asyncio
from types import SimpleNamespace

from dast.browser.crawler import (
    Crawler, normalize_url, template_key, dedup_key_for_url, page_priority,
)


def test_normalize_drops_tracking_params():
    url = "https://x.com/a?utm_source=fb&id=1"
    assert "utm_source" not in normalize_url(url)


def test_template_key_stable_across_values():
    a = template_key("https://x.com/p?id=1&q=a")
    b = template_key("https://x.com/p?id=2&q=b")
    assert a == b


def test_dedup_collapses_index():
    a = dedup_key_for_url("https://x.com/index.jsp")
    b = dedup_key_for_url("https://x.com/")
    assert a == b


def test_dedup_strips_payload_params():
    url = "https://x.com/p?q=XSS_123_abc"
    assert "XSS_123" not in dedup_key_for_url(url)


def test_high_value_pages_outscore_static_assets():
    login = page_priority("https://x.com/admin/login.jsp", 1)
    api = page_priority("https://x.com/api/v1/users?id=1", 1)
    css = page_priority("https://x.com/static/style.css", 1)
    assert login > css and api > css
    assert login >= api - 20  # both high-value, differ only by tokens


def test_query_params_and_depth_affect_priority():
    plain = page_priority("https://x.com/page", 1)
    with_id = page_priority("https://x.com/page?id=1", 1)
    deep = page_priority("https://x.com/page?id=1", 8)
    assert with_id > plain
    assert with_id > deep


def test_informational_root_page_is_not_top_priority():
    root = page_priority("https://x.com/", 0)
    admin = page_priority("https://x.com/admin/dashboard", 2)
    assert admin > root


class _FakeResponse:
    status = 200


class _FakePage:
    def __init__(self, links):
        self.links = links
        self.url = ""

    async def goto(self, url, **kwargs):
        self.url = url
        return _FakeResponse()

    async def wait_for_load_state(self, *args, **kwargs):
        return None

    async def title(self):
        return "Test Page"

    async def evaluate(self, script):
        if 'password' in script:
            return 0
        if 'forms:' in script:
            return {"forms": 0, "inputs": 0, "scripts": 0, "links": 0}
        if 'a[href]' in script:
            return self.links
        return None


class _FakeBM:
    def __init__(self, page):
        self.page = page


def _fake_crawl(monkeypatch, links, prioritize):
    cfg = SimpleNamespace(
        target_max_pages=4,
        target_max_depth=5,
        max_per_template=10,
        navigation_timeout=1000,
        spa_render_wait_ms=0,
        scan_max_duration_ms=600000,
        prioritize_pages=prioritize,
    )
    crawler = Crawler(_FakeBM(_FakePage(links)), cfg)
    for name in (
        "_discover_hidden_urls", "_drain_xhr", "_drain_requests",
        "_restore_page", "_click_forms_and_capture",
        "_click_intent_button_and_capture",
    ):
        async def noop(*args, **kwargs):
            return [] if name == "_discover_hidden_urls" else False
        monkeypatch.setattr(crawler, name, noop)

    async def run():
        return [p async for p in crawler.crawl(
            "https://x.test/", "x.test", None,
        )]
    pages = asyncio.run(run())
    return crawler, pages


def test_crawl_visits_high_value_page_before_static_asset(monkeypatch):
    links = ["/static/style.css", "/admin/login.jsp", "/about.html"]
    crawler, pages = _fake_crawl(monkeypatch, links, prioritize=True)
    urls = [p.url for p in pages]
    assert urls[0] == "https://x.test/"  # seed always first
    assert "https://x.test/admin/login.jsp" in urls[1:3], urls
    assert urls.index("https://x.test/admin/login.jsp") < urls.index(
        "https://x.test/static/style.css"
    ), urls


def test_crawl_with_prioritize_off_is_plain_bfs(monkeypatch):
    links = ["/static/style.css", "/admin/login.jsp", "/about.html"]
    crawler, pages = _fake_crawl(monkeypatch, links, prioritize=False)
    urls = [p.url for p in pages]
    assert urls[1] == "https://x.test/static/style.css", urls
    assert urls[2] == "https://x.test/admin/login.jsp", urls