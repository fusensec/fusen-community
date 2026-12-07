"""Weak / predictable session identifier check.

Collects session-like cookies for the current URL, re-requests the page
six times, and watches how the cookie values change. A cookie is
reported when its values are sequential (integer increments or a fixed
prefix over a short suffix) or simply carry too little entropy (short
length, digits-only, or a very small alphabet).
"""
from __future__ import annotations

import logging
import re
from typing import Dict, List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_TIMEOUT_MS = 8000
_SAMPLES = 6  # <= 15 requests total
_MAX_FINDINGS = 2

_SESSION_NAMES = {
    "phpsessid", "jsessionid", "asp.net_sessionid",
    "session", "sessionid", "session_id", "sid", "connect.sid",
}

_TRAILING_INT_RE = re.compile(r"(\d+)$")


def _distinct(values: List[str]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for v in values:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _common_prefix(values: List[str]) -> str:
    if not values:
        return ""
    prefix = values[0]
    for v in values[1:]:
        i = 0
        while i < len(prefix) and i < len(v) and prefix[i] == v[i]:
            i += 1
        prefix = prefix[:i]
        if not prefix:
            break
    return prefix


def _is_sequential(values: List[str]) -> bool:
    """Detect numeric increments or a fixed prefix + short suffix."""
    vals = _distinct(values)
    if len(vals) < 2:
        return False

    numbers = []
    for v in vals:
        match = _TRAILING_INT_RE.search(v)
        if match is None:
            numbers = []
            break
        numbers.append(int(match.group(1)))
    if numbers:
        deltas = [b - a for a, b in zip(numbers, numbers[1:])]
        if len(set(deltas)) == 1 and deltas[0] != 0:
            return True

    prefix = _common_prefix(vals)
    if len(prefix) >= 4 and all(
        len(v[len(prefix):]) <= 6 for v in vals
    ):
        return True
    return False


def _weak_entropy(value: str) -> bool:
    if not value:
        return False
    if len(value) < 16:
        return True
    chars = set(value.lower())
    if chars <= set("0123456789"):
        return True
    if len(chars) <= 5:
        return True
    return False


class WeakSessionCheck(BaseCheck):
    """Flags session cookies with predictable or low-entropy values."""

    name = "weak-session"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            if not urlparse(url).hostname:
                return out

            try:
                initial = await context.cookies(url)
            except Exception as e:
                logger.debug("weak-session: cookie read failed: %s", e)
                return out

            names: List[str] = []
            seen_names: set = set()
            for c in initial or []:
                name = c.get("name", "")
                if name.lower() in _SESSION_NAMES and name not in seen_names:
                    seen_names.add(name)
                    names.append(name)
            if not names:
                return out

            samples: Dict[str, List[str]] = {n: [] for n in names}
            for c in initial or []:
                name = c.get("name", "")
                value = c.get("value", "")
                if name in samples and value:
                    samples[name].append(value)

            for _ in range(_SAMPLES):
                try:
                    resp = await context.request.get(
                        url, timeout=_TIMEOUT_MS, max_redirects=0,
                    )
                    # Reading the body is not required; closing the
                    # response keeps the sample loop cheap.
                    await resp.text()
                except Exception as e:
                    logger.debug(
                        "weak-session: request to %s failed: %s", url, e,
                    )
                    continue
                try:
                    current = await context.cookies(url)
                except Exception:
                    continue
                for c in current or []:
                    name = c.get("name", "")
                    value = c.get("value", "")
                    if name in samples and value:
                        samples[name].append(value)

            for name in names:
                vals = _distinct(samples[name])
                if not vals:
                    continue

                reason = None
                if _is_sequential(vals):
                    reason = "sequential / predictable values"
                elif any(_weak_entropy(v) for v in vals):
                    reason = "low-entropy value"

                if reason is None:
                    continue

                vt = get_vuln_type("weak_session")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:WEAK_SESSION-CONFIRMED",
                    category=vt.label,
                    url=url,
                    field_name=name,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"Session cookie {name!r} carries {reason} across "
                        f"{_SAMPLES} requests to {url}. An attacker can "
                        f"guess or brute-force another user's session "
                        f"identifier and hijack their session."
                    ),
                    evidence=(
                        f"Cookie: {name}\n"
                        f"Samples observed ({len(vals)} distinct): "
                        f"{', '.join(vals[:8])}\n"
                        f"Requests issued: {_SAMPLES}\n"
                        f"Weakness: {reason}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    payload=name,
                ))
                if len(out) >= _MAX_FINDINGS:
                    break
        except Exception as e:
            logger.debug("weak-session: check failed on %s: %s", url, e)
        return out
