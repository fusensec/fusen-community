"""Web cache poisoning / deception check.

Host-scoped (one probe batch per ``target_host``). Uses Playwright's
``context.request`` only:

  * Unkeyed input poisoning — send a request carrying a random marker
    in a header (``X-Forwarded-Host``) or a query parameter
    (``fusen_cache``), then immediately repeat the identical GET
    without the marker. If the *clean* response now echoes the
    marker, the cache key omitted that input and a poisoned entry
    was served to ordinary visitors.

  * Cache deception — a dynamic route requested under a static-
    looking sibling path (``/style.css``, ``/image.png``) that still
    returns HTML with a public cache directive can get private
    responses cached and served cross-user. Guarded by an auth
    context (session cookie or login/admin path) and a real HTML
    body to avoid flagging intentional static hosting.
"""
from __future__ import annotations

import logging
import secrets
from typing import List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_MAX_REQUESTS_PER_HOST = 8
_TIMEOUT_MS = 8000

_SESSION_COOKIE_HINTS = (
    "session", "sid", "auth", "token", "jsession", "phpsessid",
)
_LOGIN_ADMIN_HINTS = (
    "login", "signin", "sign-in", "admin", "account", "dashboard",
    "profile", "panel", "secure", "password", "logout",
)
_STATIC_SUFFIXES = (
    ".css", ".js", ".map", ".json", ".xml", ".txt",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".gz", ".mp4",
)


def _has_session_cookie(cookies: list[dict]) -> bool:
    for c in cookies or []:
        name = (c.get("name") or "").lower()
        if any(h in name for h in _SESSION_COOKIE_HINTS):
            return True
    return False


async def _safe_cookies(context: BrowserContext, url: str) -> list[dict]:
    try:
        return await context.cookies(url)
    except Exception:
        return []


def _is_static_asset(path: str) -> bool:
    return (path or "").lower().endswith(_STATIC_SUFFIXES)


def _is_auth_path(path: str) -> bool:
    low = (path or "").lower()
    return any(h in low for h in _LOGIN_ADMIN_HINTS)


def _with_query_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    query = dict(parse_qsl(p.query, keep_blank_values=True))
    query[name] = value
    return urlunparse((
        p.scheme, p.netloc, p.path, p.params,
        urlencode(query), p.fragment,
    ))


def _excerpt(text: str, limit: int = 200) -> str:
    flat = " ".join((text or "").split())
    return flat[:limit]


def _marker_hit(result: tuple, marker: str) -> Optional[str]:
    """Return where the marker resurfaced in a clean response."""
    _, headers, body = result
    needle = marker.lower()
    location = headers.get("location", "") or ""
    if needle in location.lower():
        return f"Location: {_excerpt(location)}"
    if needle in (body or "").lower():
        idx = body.lower().find(needle)
        window = body[max(0, idx - 60): idx + len(marker) + 100]
        return f"Body: ...{_excerpt(window)}..."
    return None


async def _fetch(
    context: BrowserContext, url: str, budget: dict,
    headers: Optional[dict] = None,
) -> Optional[tuple]:
    """GET with a shared per-host request budget. Returns (status, headers, body)."""
    if budget["n"] >= _MAX_REQUESTS_PER_HOST:
        return None
    budget["n"] += 1
    try:
        resp = await context.request.get(
            url,
            headers=headers or None,
            timeout=_TIMEOUT_MS,
            max_redirects=0,
        )
        resp_headers = {
            k.lower(): v for k, v in (resp.headers or {}).items()
        }
        try:
            body = await resp.text()
        except Exception:
            body = ""
        return resp.status, resp_headers, body
    except Exception as e:
        logger.debug("Cache check: request to %s failed: %s", url, e)
        return None


class CachePoisoningCheck(BaseCheck):
    """Unkeyed-input cache poisoning and static-suffix cache deception."""

    name = "cache-poisoning"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        if target_host in self._tested_hosts:
            return out
        self._tested_hosts.add(target_host)

        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            return out
        if _is_static_asset(parsed.path):
            return out

        vt = get_vuln_type("cache_poisoning")
        budget = {"n": 0}
        marker_header = f"fusen-cache-{secrets.token_hex(6)}.example.com"
        marker_param = f"fusen-cache-{secrets.token_hex(6)}.example.com"

        # --- 1a. Unkeyed header -------------------------------------
        poisoned = await _fetch(
            context, url, budget,
            {"X-Forwarded-Host": marker_header},
        )
        if poisoned is not None:
            clean = await _fetch(context, url, budget)
            if clean is not None:
                hit = _marker_hit(clean, marker_header)
                if hit:
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="DAST:CACHE_POISONING-UNKEYED_HEADER",
                        category=vt.label,
                        url=url,
                        field_name="X-Forwarded-Host",
                        severity=vt.default_severity,
                        confidence="HIGH",
                        confidence_score=85,
                        cwe=[vt.cwe], owasp=[vt.owasp],
                        description=(
                            "A request carrying a random marker in the "
                            "X-Forwarded-Host header poisoned the cached "
                            "entry: the immediately following identical "
                            "GET with no such header served the marker "
                            "back to an ordinary visitor. The cache key "
                            "omits X-Forwarded-Host."
                        ),
                        evidence=(
                            f"GET {url}\n"
                            f"X-Forwarded-Host: {marker_header}\n"
                            f"Then clean GET {url} -> {hit}"
                        ),
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=vt.default_mitigation,
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        payload=marker_header,
                    ))

        # --- 1b. Unkeyed query parameter ----------------------------
        param_url = _with_query_param(url, "fusen_cache", marker_param)
        poisoned = await _fetch(context, param_url, budget)
        if poisoned is not None:
            clean = await _fetch(context, url, budget)
            if clean is not None:
                hit = _marker_hit(clean, marker_param)
                if hit:
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="DAST:CACHE_POISONING-UNKEYED_PARAM",
                        category=vt.label,
                        url=url,
                        field_name="fusen_cache",
                        severity=vt.default_severity,
                        confidence="HIGH",
                        confidence_score=85,
                        cwe=[vt.cwe], owasp=[vt.owasp],
                        description=(
                            "A request carrying a random marker in the "
                            "fusen_cache query parameter poisoned the "
                            "cached entry: the immediately following "
                            "GET without that parameter served the "
                            "marker back to an ordinary visitor. The "
                            "cache key omits this query parameter."
                        ),
                        evidence=(
                            f"GET {param_url}\n"
                            f"Query parameter: fusen_cache={marker_param}\n"
                            f"Then clean GET {url} -> {hit}"
                        ),
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=vt.default_mitigation,
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        payload=marker_param,
                    ))

        # --- 2. Cache deception -------------------------------------
        auth_context = (
            _is_auth_path(parsed.path)
            or _has_session_cookie(await _safe_cookies(context, url))
        )
        if auth_context:
            base = f"{parsed.scheme}://{parsed.netloc}"
            path = parsed.path.rstrip("/")
            for suffix in ("/style.css", "/image.png"):
                sibling = base + path + suffix
                result = await _fetch(context, sibling, budget)
                if result is None:
                    continue
                status, headers, body = result
                if status != 200:
                    continue
                ctype = headers.get("content-type", "").lower()
                if "text/html" not in ctype:
                    continue
                cc = headers.get("cache-control", "").lower()
                if "public" not in cc and "s-maxage" not in cc:
                    continue
                if len(body or "") <= 200:
                    continue
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:CACHE_DECEPTION-CONFIRMED",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"The dynamic path {parsed.path!r} is also served "
                        f"as HTML at the static-looking sibling {suffix!r} "
                        f"with a public cache directive. Combined with a "
                        f"session cookie / authenticated path, a shared "
                        f"cache may store a victim's private response "
                        f"under that URL and serve it to other users."
                    ),
                    evidence=(
                        f"GET {sibling} -> {status}\n"
                        f"Content-Type: {ctype}\n"
                        f"Cache-Control: {cc}\n"
                        f"HTML body length: {len(body)}\n"
                        f"Excerpt: {_excerpt(body)}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                ))
                break

        return out
