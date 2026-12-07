"""Path traversal / normalization auth bypass check.

A distinct class from LFI: LFI reads files on disk, this reads
*routes* that are supposed to require authentication or
authorization. The bug lives in the mismatch between how a proxy
or framework normalizes a path for *routing* and how it was
matched for an *authorization* decision.

Variants covered
-----------------
  * ``/admin/..;/``        — Tomcat (and some Spring setups) treat
    ``;`` as the start of a path parameter and strip everything
    from it to the next ``/`` *after* routing has already matched
    ``/admin``, but *before* the authorization filter re-evaluates
    the normalized path.
  * ``/admin/../admin/``   — some reverse proxies 301 ``/admin`` to
    ``/admin/`` and apply the auth rule only to the exact string
    ``/admin``, while the app server normalizes ``..`` itself and
    serves the protected resource.
  * ``/admin;.css``        — Spring (and a few other frameworks)
    strip a trailing path parameter (``;param``) before static
    resource / extension-based routing decisions, but some
    auth filters match on the raw extension instead.
  * ``/%2e%2e/admin``, ``/%252e%252e/admin`` — single and double
    percent-encoded traversal. Different layers in a stack decode
    at different times; a WAF or edge proxy may only decode once.
  * ``/admin.json``        — API-shaped sibling of an HTML route
    that a path-string allowlist did not anticipate.
  * ``/admin/x``           — trailing-segment bypass: a prefix rule
    can protect the exact path and miss a path *under* it, or vice
    versa.
  * Case variants (``/Admin``, ``/ADMIN``) — case-sensitive auth
    rules on a case-insensitive filesystem or router (classic on
    Windows/IIS, and on routers that lowercase for dispatch but
    not for the auth check).

Discovery
---------
Page-scoped: this check only has something to do when the *current*
crawled URL itself is protected (401/403). It fires its own
baseline request first (cheap — the crawler already proved the page
loads, but the crawler's final state may be post-redirect/post-auth,
so we re-request the exact URL directly to get an honest status).

Confirmation
------------
A 200 on any variant is not enough by itself — soft-404 SPA
fallbacks and catch-all routes return 200 for almost anything. The
variant response must also differ meaningfully from a generic
"not found" shape and must not simply be the login/redirect page
again. ``_looks_like_bypass`` applies the same content-shape
discipline used elsewhere in this package (see
``backup_file_checks.py``): status code plus a body-shape check.
"""
from __future__ import annotations

import logging
from typing import List, Optional
from urllib.parse import urlparse, urlunparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_PROTECTED_STATUSES = (401, 403)

# Markers that suggest the "bypassed" response is just a login
# page or a generic error page re-served with a 200, not the
# protected resource.
_LOGIN_MARKERS = (
    "name=\"password\"", "type=\"password\"",
    "sign in", "log in", "login required",
)
_NOT_FOUND_MARKERS = (
    "404", "not found", "page not found", "no route matched",
)
# WAF/edge rejection page returned with HTTP 200 — not a bypass.
_BLOCKED_MARKERS = (
    "request rejected", "request blocked", "access denied",
    "forbidden", "request could not be processed",
)


def _variants(path: str) -> List[str]:
    """Return bypass-path variants for a protected ``path``.

    ``path`` is the URL path only (e.g. ``/admin`` or
    ``/admin/users``), always without a trailing slash except for
    the root.
    """
    trimmed = path.rstrip("/") or "/"
    segments = [s for s in trimmed.split("/") if s]
    if not segments:
        return []

    last = segments[-1]
    parent = "/" + "/".join(segments[:-1])
    if parent == "/" and len(segments) == 1:
        parent = ""

    out = [
        # Tomcat matrix-parameter normalization.
        f"{trimmed}/..;/",
        f"{parent}/{last};/",
        # Spring: strip path parameter before static-resource
        # routing, which some auth filters don't re-check.
        f"{trimmed};.css",
        f"{trimmed};.js",
        f"{trimmed};%2f..",
        # Proxy/app-server normalization mismatch.
        f"{trimmed}/../{last}/",
        f"{parent}/{last}/../{last}",
        # Percent-encoded traversal — single and double encoded.
        f"{parent}/%2e%2e/{last}",
        f"{parent}/%252e%252e/{last}",
        # Extension / API-shaped sibling.
        f"{trimmed}.json",
        f"{trimmed}.html",
        # Trailing-segment bypass.
        f"{trimmed}/x",
        f"{trimmed}/.",
        # Case variants.
        f"{parent}/{last.capitalize()}",
        f"{parent}/{last.upper()}",
    ]
    seen: set = set()
    deduped: List[str] = []
    for v in out:
        v = v.replace("//", "/")
        if v and v not in seen and v != trimmed:
            seen.add(v)
            deduped.append(v)
    return deduped


def _looks_blocked(body: str) -> bool:
    low = (body or "").lower()
    return (
        any(m in low for m in _LOGIN_MARKERS)
        or any(m in low for m in _NOT_FOUND_MARKERS)
        or any(m in low for m in _BLOCKED_MARKERS)
    )


async def _fetch(
    context: BrowserContext, url: str,
) -> Optional[tuple]:
    try:
        resp = await context.request.get(
            url, timeout=8000, max_redirects=0,
        )
        body = await resp.text()
        ctype = (resp.headers.get("content-type") or "").lower()
        return resp.status, body, ctype
    except Exception as e:
        logger.debug("Path bypass: request to %s failed: %s", url, e)
        return None


class PathBypassCheck(BaseCheck):
    """Confirms auth-bypass-by-path-normalization on protected routes."""

    name = "path-bypass"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        parsed = urlparse(url)
        if not parsed.path or parsed.path == "/":
            return out

        baseline = await _fetch(context, url)
        if baseline is None:
            return out
        baseline_status, baseline_body = baseline[0], baseline[1]
        if baseline_status not in _PROTECTED_STATUSES:
            return out

        baseline_len = len(baseline_body or "")

        for variant_path in _variants(parsed.path):
            variant_url = urlunparse((
                parsed.scheme, parsed.netloc, variant_path,
                "", parsed.query, "",
            ))
            result = await _fetch(context, variant_url)
            if result is None:
                continue
            status, body = result[0], result[1]
            if status != 200:
                continue
            if _looks_blocked(body):
                continue
            # An SPA shell / HTML fallback returned for every unknown
            # path is not a bypass of a protected API route. Require an
            # API-shaped body (JSON/XML) or at least a non-HTML type.
            ctype = result[2] if len(result) > 2 else ""
            head = (body or "").lstrip()[:120].lower()
            if "html" in ctype or head.startswith("<!doctype") \
                    or head.startswith("<html"):
                continue
            if "json" not in ctype and "xml" not in ctype \
                    and not head.startswith(("{", "[")):
                continue
            # A near-identical byte count to the 401/403 page is
            # almost always the same error page re-served with a
            # different status by an edge proxy quirk, not the
            # protected resource.
            if baseline_len and abs(len(body) - baseline_len) < 20:
                continue
            if len(body.strip()) < 40:
                continue

            poc = await capture_poc_if_enabled(
                page, self.config, payload=variant_path,
            )
            vt = get_vuln_type("path_bypass")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:PATH_BYPASS-CONFIRMED",
                category=vt.label,
                url=variant_url,
                severity=vt.default_severity,
                confidence="MEDIUM",
                confidence_score=80,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"{parsed.path} returns {baseline_status} "
                    f"unauthenticated, but the path-normalization "
                    f"variant {variant_path!r} returns 200 with "
                    f"distinct content — the authorization check "
                    f"and the routing layer disagree about which "
                    f"path this request is for."
                ),
                evidence=(
                    f"Baseline: {url} -> {baseline_status}\n"
                    f"Bypass:   {variant_url} -> 200 "
                    f"({len(body)} bytes)"
                ),
                evidence_type=EvidenceType.VISUAL.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url, variant_url],
                poc_screenshot=poc,
            ))
            # One confirmed bypass per protected path is the
            # finding; trying every remaining variant just restates
            # the same underlying normalization bug.
            break

        return out
