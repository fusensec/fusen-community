"""Default / weak credential check for web login forms and API auth endpoints.

Deliberately conservative: a candidate is reported only when a baseline
request with invalid credentials behaves differently (status, body or a
success marker) from the same request using a well-known default credential
pair. Identical bodies (SPA shell/WAF pages) are never accepted as proof.

Safety: at most 2 attempts per username (never a 3-strike lockout), and an
immediate stop if the target signals lockout, rate limiting or a 429.
Web forms use the shared Playwright page (not parallel-safe); API endpoints
are probed with context.request.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_TIMEOUT_MS = 8000
_MAX_PAIRS = 9
# Never try more than 2 passwords for the same username — a third
# attempt on one account can trip a typical 3-strike lockout.
_MAX_ATTEMPTS_PER_USER = 2
_MAX_API_PATHS = 4
_MIN_BODY_LEN = 40

# Small, high-signal set — not a password spray.
_CREDENTIALS: Tuple[Tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("administrator", "admin"),
    ("root", "root"),
    ("test", "test"),
    ("guest", "guest"),
    ("demo", "demo"),
    ("user", "user"),
    ("sa", "sa"),
)


def _pairs() -> Tuple[Tuple[str, str], ...]:
    """Cap attempts at _MAX_ATTEMPTS_PER_USER per username."""
    counts: Dict[str, int] = {}
    out: List[Tuple[str, str]] = []
    for user, pw in _CREDENTIALS:
        key = user.lower()
        if counts.get(key, 0) >= _MAX_ATTEMPTS_PER_USER:
            continue
        counts[key] = counts.get(key, 0) + 1
        out.append((user, pw))
        if len(out) >= _MAX_PAIRS:
            break
    return tuple(out)

_AUTH_PATHS: Tuple[str, ...] = (
    "/api/v1/auth/login",
    "/api/auth/login",
    "/api/v1/login",
    "/auth/login",
    "/api/login",
    "/login",
)

_FAILURE_RE = re.compile(
    r"invalid|incorrect|failed|unauthorized|denied|try again|"
    r"bad credentials|not authorized|wrong|forbidden|request rejected",
    re.IGNORECASE,
)
# Stop immediately if the target says it is locking us out — continuing
# would be both rude and dangerous for the account owner.
_LOCKOUT_RE = re.compile(
    r"account\s+locked|locked\s+out|too\s+many\s+(?:attempts|requests)|"
    r"try\s+again\s+later|temporarily\s+(?:locked|disabled|blocked)|"
    r"rate\s*limit|exceeded\s+.*attempts|429",
    re.IGNORECASE,
)
_SUCCESS_RE = re.compile(
    r"sign\s*out|log\s*out|logout|welcome|dashboard|my\s*account|"
    r"account\s+summary|view\s+balance|\"token\"|access_token|"
    r"session|authenticated|profile",
    re.IGNORECASE,
)


def _fingerprint(status: int, body: str) -> str:
    raw = f"{status}|{body}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()


def _looks_blocked(body: str) -> bool:
    low = (body or "").lower()
    if "request rejected" in low or "request blocked" in low:
        return True
    return bool(_FAILURE_RE.search(low))


def _success_marker(body: str) -> Optional[str]:
    match = _SUCCESS_RE.search(body or "")
    return match.group(0) if match else None


class DefaultCredentialsCheck(BaseCheck):
    name = "default-credentials"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()
        self._tested_forms: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if not getattr(
            self.config, "enable_default_credentials", False,
        ):
            return []
        out: List[Finding] = []

        # --- Web login form (shared page, sequential) ----------------
        if target_host not in self._tested_forms:
            self._tested_forms.add(target_host)
            try:
                form = await self._detect_form(page)
                if form:
                    found = await self._check_form(
                        page, context, form, url,
                    )
                    if found:
                        out.append(found)
            except Exception as e:
                logger.debug(
                    "default-credentials: form check failed for %s: %s",
                    url, e,
                )

        # --- API auth endpoints (context.request only) ---------------
        if target_host not in self._tested_hosts:
            self._tested_hosts.add(target_host)
            try:
                found = await self._check_api(context, url)
                out.extend(found)
            except Exception as e:
                logger.debug(
                    "default-credentials: API check failed for %s: %s",
                    url, e,
                )
        return out

    # ------------------------------------------------------------------
    @staticmethod
    async def _detect_form(page: Page) -> Optional[Dict[str, str]]:
        return await page.evaluate(
            """() => {
                for (const form of document.querySelectorAll('form')) {
                    const pw = form.querySelector('input[type="password"]');
                    if (!pw || pw.disabled || pw.offsetParent === null)
                        continue;
                    const style = getComputedStyle(pw);
                    if (style.display === 'none' || style.visibility === 'hidden')
                        continue;
                    const users = Array.from(form.querySelectorAll(
                        'input[type="text"], input[type="email"], input:not([type])'
                    )).filter(u => !u.disabled);
                    if (!users.length) continue;
                    const user = users[0];
                    const uSel = user.name ? '[name="' + user.name + '"]'
                        : user.id ? '[id="' + user.id + '"]' : '';
                    const pSel = pw.name ? '[name="' + pw.name + '"]'
                        : pw.id ? '[id="' + pw.id + '"]' : '';
                    if (!uSel || !pSel) continue;
                    return {
                        action: form.getAttribute('action') || '',
                        method: (form.getAttribute('method') || 'POST').toUpperCase(),
                        userSelector: uSel, pwSelector: pSel,
                        userField: user.name || user.id || 'username',
                        pwField: pw.name || pw.id || 'password',
                    };
                }
                return null;
            }"""
        )

    async def _check_form(
        self, page: Page, context: BrowserContext,
        form: Dict[str, str], url: str,
    ) -> Optional[Finding]:
        from urllib.parse import urljoin
        target = urljoin(url, form.get("action") or "")
        baseline = await self._submit_form(
            page, form, "invalid-user-fusen", "invalid-pass-fusen",
        )
        if baseline is None:
            return None
        if _looks_blocked(baseline["body"]):
            # Login failure is expected for invalid creds — that's a
            # useful baseline, not a reason to abort.
            pass
        for user, pw in _pairs():
            result = await self._submit_form(page, form, user, pw)
            if result is None:
                continue
            if _LOCKOUT_RE.search(result["body"]):
                logger.info(
                    "default-credentials: lockout/rate-limit detected "
                    "on %s — stopping further attempts", target,
                )
                break
            if self._is_success(baseline, result):
                return self._finding(
                    url, target, f"{user}:{pw}",
                    f"Web login form accepts the default credential "
                    f"pair {user!r}:{pw!r}. A baseline submission with "
                    f"invalid credentials returned a different response.",
                    f"Baseline: {baseline['url']} -> "
                    f"{baseline['fingerprint'][:12]}\n"
                    f"With {user}:{pw}: {result['url']} -> "
                    f"{result['fingerprint'][:12]}",
                )
        return None

    async def _submit_form(
        self, page: Page, form: Dict[str, str],
        user: str, pw: str,
    ) -> Optional[Dict[str, str]]:
        try:
            await page.goto(page.url, wait_until="domcontentloaded",
                            timeout=_TIMEOUT_MS)
            await page.fill(form["userSelector"], user)
            await page.fill(form["pwSelector"], pw)
            await page.evaluate(
                """() => {
                    for (const f of document.querySelectorAll('form')) {
                        if (!f.querySelector('input[type="password"]'))
                            continue;
                        const b = f.querySelector(
                            'input[type="submit"], button[type="submit"]');
                        if (b) { b.click(); return; }
                        f.submit(); return;
                    }
                }"""
            )
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            body = await page.content()
            return {
                "url": page.url,
                "body": body,
                "fingerprint": _fingerprint(200, body),
            }
        except Exception as e:
            logger.debug("default-credentials: form submit failed: %s", e)
            return None

    # ------------------------------------------------------------------
    async def _check_api(
        self, context: BrowserContext, url: str,
    ) -> List[Finding]:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        out: List[Finding] = []
        seen: set = set()
        for path in _AUTH_PATHS[:_MAX_API_PATHS]:
            endpoint = origin + path
            if endpoint in seen:
                continue
            seen.add(endpoint)
            baseline = await self._post_json(
                context, endpoint, "invalid-user-fusen",
                "invalid-pass-fusen",
            )
            if baseline is None:
                continue
            for user, pw in _pairs():
                result = await self._post_json(
                    context, endpoint, user, pw,
                )
                if result is None:
                    continue
                if _LOCKOUT_RE.search(result["body"]):
                    logger.info(
                        "default-credentials: lockout/rate-limit "
                        "detected on %s — stopping", endpoint,
                    )
                    return out
                if self._is_success(baseline, result):
                    out.append(self._finding(
                        url, endpoint, f"{user}:{pw}",
                        f"API login endpoint accepts the default "
                        f"credential pair {user!r}:{pw!r}. A baseline "
                        f"submission with invalid credentials returned "
                        f"a different response.",
                        f"Baseline: {baseline['status']} -> "
                        f"{baseline['fingerprint'][:12]}\n"
                        f"With {user}:{pw}: {result['status']} -> "
                        f"{result['fingerprint'][:12]}\n"
                        f"Response: {result['body'][:200]}",
                    ))
                    break
            if len(out) >= 2:
                break
        return out

    @staticmethod
    async def _post_json(
        context: BrowserContext, endpoint: str,
        user: str, pw: str,
    ) -> Optional[Dict[str, Any]]:
        body = json.dumps({
            "username": user, "user": user, "email": user,
            "password": pw, "pass": pw,
        })
        try:
            resp = await context.request.post(
                endpoint,
                data=body,
                headers={"Content-Type": "application/json"},
                timeout=_TIMEOUT_MS,
                max_redirects=0,
            )
            text = await resp.text()
            return {
                "status": resp.status,
                "body": text or "",
                "fingerprint": _fingerprint(resp.status, text or ""),
            }
        except Exception as e:
            logger.debug(
                "default-credentials: API request to %s failed: %s",
                endpoint, e,
            )
            return None

    @staticmethod
    def _is_success(
        baseline: Dict[str, Any], result: Dict[str, Any],
    ) -> bool:
        b_status = baseline["status"]
        r_status = result["status"]
        # A different status alone is not enough; the successful
        # response must also avoid failure markers and either carry a
        # success marker or differ substantially from the baseline body.
        if _looks_blocked(result["body"]):
            return False
        result_marker = _success_marker(result["body"])
        baseline_marker = _success_marker(baseline["body"])
        if result_marker and result_marker != baseline_marker:
            return True
        if r_status != b_status and r_status in (200, 201, 202, 302, 303):
            if abs(len(result["body"]) - len(baseline["body"])) > 100:
                return True
        return False

    @staticmethod
    def _finding(
        url: str, endpoint: str, credential: str,
        description: str, evidence: str,
    ) -> Finding:
        vt = get_vuln_type("default_credentials")
        return Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:DEFAULT-CREDENTIALS",
            category=vt.label,
            url=endpoint or url,
            severity=vt.default_severity,
            confidence="HIGH",
            confidence_score=85,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=description,
            evidence=evidence,
            evidence_type=EvidenceType.VISUAL.value,
            payload=credential,
            mitigation=vt.default_mitigation,
            verdict="TRUE_POSITIVE",
            affected_urls=[url],
        )
