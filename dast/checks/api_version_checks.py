"""API version downgrade / unversioned-route authorization check.

A protected endpoint under ``/api/vN/...`` is sometimes mirrored by an
older, newer, unversioned, or ``/internal/v1`` sibling that never had
the auth middleware applied. This check requests the seed path, and if
it demands authentication (401/403), looks for a sibling version that
serves the same capability unauthenticated (200 with real content).
Target-scoped and request-bounded like the other check-layer modules.
"""
from __future__ import annotations

import logging
import re
from typing import List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_PROTECTED_STATUSES = (401, 403)
_MAX_SEEDS = 3
_MAX_FINDINGS = 2
_MAX_REQUESTS = 18
_MIN_BODY_LEN = 100

_FIXED_SEEDS = (
    "/api/v1/users",
    "/api/v1/me",
    "/api/v1/account",
    "/api/v1/admin",
    "/v1/users",
    "/api/users",
)

_VERSION_RE = re.compile(
    r"^(?P<prefix>.*/)v(?P<num>\d+)(?P<suffix>/.*)$"
)

_LOGIN_MARKERS = (
    "name=\"password\"", "type=\"password\"",
    "sign in", "log in", "login required",
)
_NOT_FOUND_MARKERS = (
    "404", "not found", "page not found", "no route matched",
)
# WAF / edge-proxy rejection pages. A 200 status with one of these
# bodies is a BLOCK, not a successful downgrade.
_BLOCKED_MARKERS = (
    "request rejected", "request blocked", "access denied",
    "forbidden", "request could not be processed",
)


def _looks_blocked(body: str) -> bool:
    low = (body or "").lower()
    return (
        any(m in low for m in _LOGIN_MARKERS)
        or any(m in low for m in _NOT_FOUND_MARKERS)
        or any(m in low for m in _BLOCKED_MARKERS)
    )


def _seed_paths(path: str) -> List[str]:
    """Return the seed API paths to probe, based on the crawled path."""
    m = _VERSION_RE.match(path or "")
    if m and m.group("prefix") in ("/", "/api/"):
        return [path]
    return list(_FIXED_SEEDS[:_MAX_SEEDS])


def _sibling_paths(seed: str) -> List[str]:
    """Return sibling-version paths for one seed API path."""
    m = _VERSION_RE.match(seed)
    if m:
        prefix = m.group("prefix")
        n = int(m.group("num"))
        suffix = m.group("suffix")
        out = [
            f"{prefix}v{n - 1}{suffix}",
            f"{prefix}v{n + 1}{suffix}",
            f"{prefix.rstrip('/')}{suffix}",
            f"/internal/v1{suffix}",
        ]
    else:
        # Unversioned seed (e.g. /api/users): synthesize versioned
        # siblings and an internal path from its trailing segments.
        if seed.startswith("/api/"):
            base, rest = "/api/", seed[len("/api/"):]
        elif seed.startswith("/"):
            base, rest = "/", seed[1:]
        else:
            return []
        suffix = "/" + rest
        out = [
            f"{base}v1{suffix}",
            f"{base}v2{suffix}",
            f"{base}v0{suffix}",
            f"/internal/v1{suffix}",
        ]

    seen = {seed}
    deduped: List[str] = []
    for candidate in out:
        if candidate and candidate not in seen:
            seen.add(candidate)
            deduped.append(candidate)
    return deduped


async def _fetch(
    context: BrowserContext, url: str, budget: dict,
) -> Optional[tuple]:
    if budget["n"] >= _MAX_REQUESTS:
        return None
    budget["n"] += 1
    try:
        resp = await context.request.get(
            url, timeout=8000, max_redirects=0,
        )
        body = await resp.text()
        ctype = (resp.headers.get("content-type") or "").lower()
        return resp.status, body, ctype
    except Exception as e:
        logger.debug("API version downgrade: request to %s failed: %s", url, e)
        return None


class ApiVersionDowngradeCheck(BaseCheck):
    """Confirms auth bypass via an unauthenticated sibling API version."""

    name = "api-version-downgrade"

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
        origin = f"{parsed.scheme}://{parsed.netloc}"

        vt = get_vuln_type("api_version_downgrade")
        budget = {"n": 0}

        for seed_path in _seed_paths(parsed.path)[:_MAX_SEEDS]:
            if len(out) >= _MAX_FINDINGS or budget["n"] >= _MAX_REQUESTS:
                break

            seed_url = origin + seed_path
            baseline = await _fetch(context, seed_url, budget)
            if baseline is None:
                continue
            seed_status = baseline[0]
            if seed_status not in _PROTECTED_STATUSES:
                continue

            for candidate_path in _sibling_paths(seed_path):
                if len(out) >= _MAX_FINDINGS or budget["n"] >= _MAX_REQUESTS:
                    break

                candidate_url = origin + candidate_path
                result = await _fetch(context, candidate_url, budget)
                if result is None:
                    continue
                status, body = result[0], result[1]
                if status != 200:
                    continue
                if len(body or "") < _MIN_BODY_LEN:
                    continue
                if _looks_blocked(body):
                    continue
                # An SPA shell (HTML returned for every unknown path) is
                # not a downgraded API endpoint. Require an API-shaped
                # content type or JSON body before calling it confirmed.
                ctype = (result[2] if len(result) > 2 else "") or ""
                head = (body or "").lstrip()[:120].lower()
                if "html" in ctype or head.startswith("<!doctype") \
                        or head.startswith("<html"):
                    continue
                if "json" not in ctype and "xml" not in ctype \
                        and not head.startswith(("{", "[")):
                    continue

                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:API_VERSION_DOWNGRADE-CONFIRMED",
                    category=vt.label,
                    url=candidate_url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe],
                    owasp=[vt.owasp],
                    description=(
                        f"Seed API path {seed_path!r} requires "
                        f"authentication ({seed_status}), but sibling "
                        f"version {candidate_path!r} returns 200 with "
                        f"real content without auth — the same "
                        f"capability is reachable on an unprotected "
                        f"version of the API."
                    ),
                    evidence=(
                        f"Seed (auth required): {seed_url} -> {seed_status}\n"
                        f"Downgraded (open):    {candidate_url} -> 200 "
                        f"({len(body or '')} bytes)"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url, candidate_url],
                    payload=candidate_path,
                ))

        return out
