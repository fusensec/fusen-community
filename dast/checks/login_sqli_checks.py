"""Login SQL injection / auth bypass check.

Detects authentication bypass via SQL injection in login forms.
Uses the LLM for enrichment when available.

Two-layer false-positive defense
--------------------------------
1. Pre-check (``_looks_like_login_page``): skips pages that are
   clearly not login forms.
2. Strict confirmation (``_is_auth_bypass``): requires a positive
   authentication signal in the response body.

WAF evasion
-----------
Login forms are the most heavily WAF-protected input on any real
target. This check now builds its payload set via
``build_payload_set`` so the same evasion variants the dynamic
tester uses are also tried against the username field. The cap
(``_LOGIN_ATTEMPTS``) keeps runtime bounded — login attempts are
slower than simple field submissions, and a WAF that blocks the
first dozen variants will not be defeated by the sixtieth.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Dict, List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding
from shared.llm_client import OllamaClient

from dast.injectors.payloads import build_payload_set

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf

logger = logging.getLogger(__name__)


# Upper bound on login attempts per form. Each attempt is a full
# form fill + submit + load-wait cycle, so this stays small even
# when WAF evasion expands the payload set.
_LOGIN_ATTEMPTS = 12


# ====================================================================
# Label stripping
# ====================================================================
_LABELS = (
    "Exploitation Steps", "Exploitation Step",
    "Description", "Evidence", "Finding",
    "Remediation", "Remedy", "Fix", "Solution", "Recommendation",
    "Steps", "Step", "Payload", "Impact",
)
_STEP_PREFIX = re.compile(r"^\d+\s*[:.\-]\s*")
_STRIP_CHARS = " \t\r\n:.-–—\u00a0\u202f\u2009\u2007"


def _strip_labels(text: str) -> str:
    if not text:
        return ""
    out = str(text).lstrip(_STRIP_CHARS)
    changed = True
    while changed:
        changed = False
        for label in _LABELS:
            if out.startswith(label):
                out = out[len(label):].lstrip(_STRIP_CHARS)
                changed = True
    out = _STEP_PREFIX.sub("", out)
    return out.strip()


# ====================================================================
# Auth-signal regexes
# ====================================================================
_SUCCESS_RE = re.compile(
    r"sign\s*out|log\s*out|logout|my\s*account|dashboard|"
    r"welcome|account\s+summary|transfer|view\s*balance|"
    r"my\s*portfolio|logoff|sign\s*off|profile|settings",
    re.IGNORECASE,
)
# A login page often has "Profile"/"Settings" links in a public nav
# bar. Only these signals are strong enough to call a real login.
_STRONG_SUCCESS_RE = re.compile(
    r"sign\s*out|log\s*out|logout|logoff|sign\s*off|"
    r"welcome\s+back|my\s*account|account\s+summary|"
    r"view\s*balance|my\s*portfolio",
    re.IGNORECASE,
)
_FAILURE_RE = re.compile(
    r"invalid|incorrect|login\s*failed|authentication\s*failed|"
    r"try\s+again|unable\s*to\s*log|bad\s*credentials|"
    r"access\s*denied|not\s*authorized",
    re.IGNORECASE,
)
# A SQL error page can look like a "success" to a naive body-size or
# broad-keyword check. It is evidence of SQLi, not of an auth bypass,
# so it must never be reported as one (and must never get a PoC that
# claims authentication succeeded).
_SQL_ERROR_RE = re.compile(
    r"syntax\s+error|sql\s+(?:error|syntax)|unclosed\s+quotation|"
    r"unterminated\s+(?:string|quoted)|encountered\s+\S+\s+at\s+line|"
    r"ora-\d{4,5}|microsoft\s+ole\s+db|java\.sql\.sqlexception|"
    r"warning:\s*mysql|pg::syntaxerror|you\s+have\s+an\s+error\s+in\s+"
    r"your\s+sql\s+syntax|error\s+in\s+(?:your\s+)?sql\s+syntax|"
    # Generic DB-engine errors (HSQLDB, MySQL, Postgres, SQLite, MSSQL).
    # e.g. "'SLEEP' is not recognized as a function or procedure."
    r"is\s+not\s+recognized\s+as\s+a\s+(?:function|procedure)|"
    r"not\s+recognized\s+as\s+a\s+function|unrecognized\s+function|"
    r"unknown\s+function|no\s+such\s+function|function\s+or\s+procedure|"
    r"unexpected\s+token|unknown\s+column|unknown\s+table|"
    r"incorrect\s+syntax\s+near|syntax\s+error\s+at\s+or\s+near|"
    r"org\.hsqldb|sqlstate|jdbc",
    re.IGNORECASE,
)

_LOGIN_URL_TOKENS = (
    "login", "signin", "sign-in", "sign_in",
    "auth", "session", "account/login",
)
_NON_LOGIN_TOKENS = (
    "404", "notfound", "not-found", "page-not-found",
    "error", "forbidden", "denied", "unauthorized",
    "access-denied",
)


class LoginSqliCheck(BaseCheck):
    name = "login-sqli"

    def __init__(
        self, config, llm_client: Optional[OllamaClient] = None,
    ):
        super().__init__(config)
        self.llm = llm_client
        self._confirmed_forms: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if not self.config.enable_login_sqli:
            return []

        if not await self._looks_like_login_page(page, url):
            logger.debug(
                "login-sqli: skipping non-login page %s", url,
            )
            return []

        try:
            form_info = await self._detect_login_form(page)
        except Exception:
            return []
        if not form_info:
            return []

        form_key = (
            target_host,
            form_info.get("action", ""),
            form_info["userField"],
            form_info["pwField"],
        )
        if form_key in self._confirmed_forms:
            return []

        # Build the payload list from the shared WAF-aware helper
        # so login forms get the same evasion variants as regular
        # form fields. Cap to _LOGIN_ATTEMPTS to keep the check's
        # runtime bounded.
        waf = getattr(self.config, "waf_evasion", None)
        waf_enabled = bool(getattr(waf, "enabled", False))
        waf_level = getattr(waf, "level", "moderate")
        max_evasion = int(
            getattr(waf, "max_evasion_payloads_per_input", 6)
        )

        raw_payloads = build_payload_set(
            vuln_type="sqli",
            waf_level=waf_level,
            include_latest=True,
            include_evasion=waf_enabled,
            max_evasion=max_evasion,
            waf_name=detected_waf(self.config),
        )
        login_payloads = [
            {"user": p, "pw": "x"}
            for p in raw_payloads[:_LOGIN_ATTEMPTS]
        ]

        logger.debug(
            "login-sqli: testing %s with %d payloads "
            "(evasion=%s level=%s)",
            form_info["userField"],
            len(login_payloads),
            "on" if waf_enabled else "off",
            waf_level,
        )

        try:
            await page.goto(url, wait_until="domcontentloaded")
            await asyncio.sleep(0.4)
            baseline = await self._submit_login(
                page, form_info,
                f"invalid_user_{int(time.time())}",
                f"invalid_pass_{int(time.time())}",
            )
        except Exception:
            return []

        for payload in login_payloads:
            try:
                await page.goto(url, wait_until="domcontentloaded")
                await asyncio.sleep(0.4)
                result = await self._submit_login(
                    page, form_info, payload["user"], payload["pw"],
                )
            except Exception:
                continue

            if self._is_auth_bypass(baseline, result):
                self._confirmed_forms.add(form_key)
                # Capture while the authenticated response is still on
                # screen — the generic BaseCheck wrapper would otherwise
                # screenshot whichever page happened to be left behind.
                signal = self._auth_signal(result) or "login accepted"
                poc = await self._confirmed_poc(page, payload, signal)
                finding = await self._build_finding(
                    url, page.url, form_info, payload, result,
                )
                finding.poc_screenshot = poc
                return [finding]
        try:
            await page.goto(url, wait_until="domcontentloaded")
        except Exception:
            pass
        return []

    @staticmethod
    async def _looks_like_login_page(page: Page, url: str) -> bool:
        try:
            title = (await page.title() or "").lower()
        except Exception:
            title = ""

        parsed = urlparse(url)
        path = (parsed.path or "").lower()
        haystack = f"{path} {title}"

        if any(tok in haystack for tok in _NON_LOGIN_TOKENS):
            logger.debug(
                "login-sqli: negative signal in %r", haystack[:80],
            )
            return False

        url_ok = any(tok in haystack for tok in _LOGIN_URL_TOKENS)

        try:
            visible_pw = await page.evaluate(
                """() => {
                    const inputs = document.querySelectorAll(
                        'input[type="password"]');
                    for (const pw of inputs) {
                        const style = getComputedStyle(pw);
                        if (pw.offsetParent === null) continue;
                        if (style.visibility === 'hidden') continue;
                        if (style.display === 'none') continue;
                        if (pw.disabled) continue;
                        if (!pw.closest('form')) continue;
                        return true;
                    }
                    return false;
                }"""
            )
        except Exception:
            visible_pw = False

        if not url_ok and not visible_pw:
            return False
        if not url_ok:
            try:
                heading_ok = await page.evaluate(
                    """() => {
                        const hs = document.querySelectorAll(
                            'h1, h2, h3, legend, [role="heading"]');
                        for (const h of hs) {
                            const t = (h.textContent || '')
                                .toLowerCase();
                            if (/sign\\s*in|log\\s*in|login|authenticate/
                                .test(t)) return true;
                        }
                        return false;
                    }"""
                )
            except Exception:
                heading_ok = False
            if not heading_ok:
                return False

        return bool(visible_pw)

    @staticmethod
    async def _detect_login_form(page: Page) -> Optional[Dict[str, str]]:
        return await page.evaluate(
            """() => {
                const forms = Array.from(document.querySelectorAll('form'));
                for (const form of forms) {
                    const pw = form.querySelector(
                        'input[type="password"]');
                    if (!pw) continue;
                    const style = getComputedStyle(pw);
                    if (pw.offsetParent === null) continue;
                    if (style.visibility === 'hidden') continue;
                    if (style.display === 'none') continue;
                    if (pw.disabled) continue;

                    const textInputs = Array.from(form.querySelectorAll(
                        'input[type="text"], input[type="email"], input:not([type])'
                    ));
                    if (textInputs.length === 0) continue;
                    const user = textInputs[0];
                    const userSelector = user.name
                        ? '[name="' + user.name + '"]'
                        : user.id ? '[id="' + user.id + '"]' : '';
                    const pwSelector = pw.name
                        ? '[name="' + pw.name + '"]'
                        : pw.id ? '[id="' + pw.id + '"]' : '';
                    if (!userSelector || !pwSelector) continue;
                    return {
                        action: form.getAttribute('action') || '',
                        method: (form.getAttribute('method') || 'POST')
                            .toUpperCase(),
                        userField: user.name || user.id || '',
                        pwField: pw.name || pw.id || '',
                        userSelector, pwSelector,
                    };
                }
                return null;
            }"""
        )

    @staticmethod
    async def _submit_login(
        page: Page, form_info: Dict[str, str],
        user_value: str, pw_value: str,
    ) -> Dict[str, str]:
        try:
            await page.fill(form_info["userSelector"], user_value)
            await page.fill(form_info["pwSelector"], pw_value)
        except Exception:
            return {"url": page.url, "body": "", "submitted": "false"}

        await page.evaluate(
            """() => {
                const forms = Array.from(document.querySelectorAll('form'));
                for (const form of forms) {
                    if (!form.querySelector('input[type="password"]'))
                        continue;
                    const btn = form.querySelector(
                        'input[type="submit"], button[type="submit"]');
                    if (btn) { btn.click(); return; }
                    form.submit();
                    return;
                }
            }"""
        )
        try:
            await page.wait_for_load_state(
                "networkidle", timeout=8000,
            )
        except Exception:
            pass
        await asyncio.sleep(0.6)
        return {
            "url": page.url,
            "body": await page.content(),
            "submitted": "true",
        }

    @staticmethod
    def _auth_signal(result: Dict[str, str]) -> Optional[str]:
        """Return the matched authentication marker, or None.

        A response is only considered authenticated when it carries a
        strong login signal (e.g. a Sign Out link), has no login-failure
        text, and is not a database error page. The old body-size
        heuristic happily classified large SQL error pages as bypasses,
        which produced findings whose PoC showed a syntax error.
        """
        if result.get("submitted") != "true":
            return None
        body = result.get("body", "") or ""
        if not body:
            return None
        if _SQL_ERROR_RE.search(body):
            return None
        if _FAILURE_RE.search(body):
            return None
        strong = _STRONG_SUCCESS_RE.search(body)
        if strong:
            return strong.group(0)
        weak = _SUCCESS_RE.search(body)
        if weak:
            return weak.group(0)
        return None

    @staticmethod
    def _is_auth_bypass(
        baseline: Dict[str, str], result: Dict[str, str],
    ) -> bool:
        signal = LoginSqliCheck._auth_signal(result)
        if not signal:
            return False

        baseline_body = baseline.get("body", "") or ""
        baseline_success = bool(_SUCCESS_RE.search(baseline_body))
        baseline_failure = bool(_FAILURE_RE.search(baseline_body))
        # If the unauthenticated response already looked logged in and
        # carried no failure text, a "success" marker proves nothing.
        if baseline_success and not baseline_failure:
            return False
        # Many sites put "Sign Out" / "My Account" in a site-wide nav bar
        # that is present on the login page AND on error pages. A signal
        # that also appears in the unauthenticated baseline is not proof
        # that this response is authenticated.
        if re.search(re.escape(signal), baseline_body, re.IGNORECASE):
            return False
        return True

    async def _confirmed_poc(
        self, page: Page, payload: Dict[str, str], signal: str,
    ) -> Optional[str]:
        """Capture the authenticated response with an annotation banner.

        The screenshot is taken immediately after the successful login,
        before any navigation, so it shows the very response that was
        classified as a bypass — not a later SQL error page.
        """
        from dast.browser.poc_capture import capture_poc_if_enabled

        detail = (
            f"Authenticated signal '{signal}' after sending "
            f"username {payload['user']!r}"
        )
        try:
            return await capture_poc_if_enabled(
                page, self.config,
                payload=detail,
                label="SQLi auth bypass confirmed",
            )
        except Exception as e:
            logger.debug("login-sqli: PoC capture failed: %s", e)
            return None

    async def _build_finding(
        self, source_url: str, submit_url: str,
        form_info: Dict[str, str], payload: Dict[str, str],
        result: Dict[str, str],
    ) -> Finding:
        severity = "CRITICAL"
        mitigation = (
            "Use parameterized queries for authentication. Never "
            "concatenate credentials into SQL."
        )
        if self.llm and self.llm.available:
            enriched = self.llm.enrich_dast(
                vuln_type="sqli",
                evidence=(
                    f"Authentication bypass via SQL injection: payload "
                    f"'{payload['user']}' in '{form_info['userField']}'"
                ),
                payload=payload["user"],
                snippet=result.get("body", ""),
            )
            if enriched:
                sev = enriched.get("severity", "Critical")
                severity = sev.upper()
                if enriched.get("recommendation"):
                    mitigation = (
                        _strip_labels(enriched["recommendation"])
                        or mitigation
                    )

        steps = [
            f"Submit username '{payload['user']}' and any password "
            f"to the login form at {source_url}.",
            "Observe that login is accepted and the application "
            "returns an authenticated page.",
            "The SQL condition overrides the password check, granting "
            "access without valid credentials.",
        ]

        return Finding(
            source=FindingSource.DAST.value,
            rule_id="LOGIN-SQLI:auth-bypass",
            category="SQLi",
            url=submit_url,
            field_name=form_info["userField"],
            severity=severity,
            confidence="HIGH",
            confidence_score=92,
            cwe=["CWE-89"], owasp=["A03:2021"],
            description=(
                "Authentication bypass via SQL injection in login "
                f"form. Payload '{payload['user']}' in field "
                f"'{form_info['userField']}' returned an authenticated "
                "response instead of the login failure page."
            ),
            evidence=f"Login bypass confirmed at {submit_url}",
            evidence_type=EvidenceType.VISUAL.value,
            payload=(
                f"{form_info['userField']}={payload['user']}&"
                f"{form_info['pwField']}={payload['pw']}"
            ),
            mitigation=mitigation,
            verdict="TRUE_POSITIVE",
            exploitation_steps=steps,
            affected_urls=[submit_url],
        )