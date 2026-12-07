"""Missing rate limiting / account lockout check.

Repeatedly submits wrong credentials to a discovered POST login form and
looks for any sign that the endpoint pushes back: a 429/403 status, a
lockout / throttle message in the body, a ``Retry-After`` response
header, or response times that grow as the attempt count rises.

Target-scoped: one probe set per host. Each submission uses a short
timeout and redirects are not followed, so a successful login returns
its 302 directly rather than pulling the check deeper into the app.
"""
from __future__ import annotations

import logging
import time
from typing import List, Optional
from urllib.parse import urljoin, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_ATTEMPTS = 12  # <= 15 requests total
_TIMEOUT_MS = 8000

_LOCKOUT_MARKERS = (
    "too many", "too many attempts", "too many requests",
    "rate limit", "rate-limit", "ratelimit", "429",
    "account locked", "account is locked", "locked out",
    "temporarily locked", "temporarily blocked", "blocked",
    "try again later", "try again in", "wait a moment",
    "exceeded", "throttled", "suspended", "captcha required",
    "unusual activity", "security lockout",
)


async def _discover_login_forms(page: Page) -> List[dict]:
    """Return POST forms that look like a login / auth / forgot form."""
    try:
        return await page.evaluate(
            """() => {
                const out = [];
                for (const form of Array.from(
                        document.querySelectorAll('form'))) {
                    const method = (form.getAttribute('method') || 'GET')
                        .toUpperCase();
                    if (method !== 'POST') continue;
                    const action = form.getAttribute('action') || '';
                    const fields = [];
                    for (const el of form.querySelectorAll(
                            'input, textarea, select')) {
                        const name = el.name || el.id || '';
                        if (!name) continue;
                        fields.push({
                            name: name,
                            type: (el.type || el.tagName || '').toLowerCase(),
                            value: el.value || '',
                        });
                    }
                    const hasPassword = fields.some(
                        f => f.type === 'password');
                    const hint = /login|signin|sign-in|auth|forgot|reset|password/i
                        .test(action);
                    if (!hasPassword && !hint) continue;
                    out.push({action: action, fields: fields});
                }
                return out;
            }"""
        ) or []
    except Exception as e:
        logger.debug("rate-limit: form discovery failed: %s", e)
        return []


def _wrong_credentials(fields: List[dict]) -> dict:
    """Build a plausible failed-login body from the form's fields."""
    data: dict = {}
    for f in fields:
        name = f.get("name", "")
        ftype = (f.get("type") or "").lower()
        if not name:
            continue
        if ftype in ("submit", "button", "reset", "image", "file"):
            continue
        if ftype == "hidden":
            data[name] = f.get("value", "")
        elif ftype == "password":
            data[name] = "FusenWrongPass1!"
        elif ftype == "email":
            data[name] = "fusen-wrong@example.com"
        else:
            data[name] = f.get("value") or "fusen-wrong-user"
    return data


def _has_lockout_marker(body: str) -> bool:
    low = (body or "").lower()
    return any(marker in low for marker in _LOCKOUT_MARKERS)


def _delay_increased(durations: List[float]) -> bool:
    """True when the last requests are markedly slower than the first."""
    if len(durations) < 8:
        return False
    early = sum(durations[:4]) / 4
    late = sum(durations[-4:]) / 4
    return late > (early * 2.5) + 0.3


class RateLimitCheck(BaseCheck):
    """Detects a login endpoint that accepts unlimited rapid attempts."""

    name = "rate-limit"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            key = target_host or url
            if key in self._tested_hosts:
                return out
            self._tested_hosts.add(key)

            parsed = urlparse(url)
            forms = await _discover_login_forms(page)
            if not forms:
                return out

            target: Optional[str] = None
            payload: Optional[dict] = None
            for form in forms:
                action = (form.get("action") or "").strip()
                candidate = urljoin(url, action) if action else url
                cp = urlparse(candidate)
                if cp.netloc and cp.netloc != parsed.netloc:
                    continue  # never leave the target host
                data = _wrong_credentials(form.get("fields") or [])
                if not data:
                    continue
                target, payload = candidate, data
                break
            if target is None or payload is None:
                return out

            statuses: List[int] = []
            bodies: List[str] = []
            headers_list: List[dict] = []
            durations: List[float] = []

            for _ in range(_ATTEMPTS):
                started = time.monotonic()
                try:
                    resp = await context.request.post(
                        target, form=payload,
                        timeout=_TIMEOUT_MS, max_redirects=0,
                    )
                    status = resp.status
                    resp_headers = dict(resp.headers or {})
                    try:
                        body = await resp.text()
                    except Exception:
                        body = ""
                except Exception as e:
                    logger.debug(
                        "rate-limit: request to %s failed: %s", target, e,
                    )
                    continue
                durations.append(time.monotonic() - started)
                statuses.append(status)
                bodies.append(body or "")
                headers_list.append(resp_headers)

            if len(statuses) < _ATTEMPTS:
                # Incomplete sample: too many failed requests to call it.
                return out

            blocked = False
            for status, body, resp_headers in zip(
                statuses, bodies, headers_list,
            ):
                lower_headers = {
                    str(k).lower(): v for k, v in resp_headers.items()
                }
                if status in (429, 403):
                    blocked = True
                    break
                if status not in (200, 302):
                    blocked = True
                    break
                if "retry-after" in lower_headers:
                    blocked = True
                    break
                if _has_lockout_marker(body):
                    blocked = True
                    break

            if blocked or _delay_increased(durations):
                return out

            vt = get_vuln_type("rate_limit")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:RATE_LIMIT-MISSING",
                category=vt.label,
                url=target,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"Submitted {len(statuses)} rapid wrong-credential "
                    f"requests to the login endpoint {target}. Every "
                    f"response was 200/302 with no 429/403 status, "
                    f"lockout marker, Retry-After header, or increasing "
                    f"response delay — the endpoint has no effective "
                    f"rate limiting or account lockout, so credentials "
                    f"can be brute-forced."
                ),
                evidence=(
                    f"POST {target} (wrong credentials) x{len(statuses)}\n"
                    f"Statuses: "
                    f"{', '.join(str(s) for s in statuses)}\n"
                    f"Response times (ms): "
                    f"{', '.join(str(int(d * 1000)) for d in durations)}\n"
                    f"Requests sent: {len(statuses)} (limit {_ATTEMPTS})\n"
                    f"No 429/403, lockout marker, Retry-After, or "
                    f"increasing delay observed."
                ),
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[target],
                payload="wrong-credentials x" + str(len(statuses)),
            ))
        except Exception as e:
            logger.debug("rate-limit: check failed on %s: %s", url, e)
        return out
