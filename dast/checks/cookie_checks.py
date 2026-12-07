"""Cookie flag checks.

Findings are grouped per page and per flag, and split into session
cookies vs. non-session cookies so severity reflects real risk.
Severity is locked — reconcile_severity() will not downgrade it.
"""
from __future__ import annotations

import re
from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


_SESSION_COOKIE_NAMES = {
    "jsessionid", "phpsessid", "asp.net_sessionid",
    "atg_session_id", "connect.sid",
    "sessionid", "session_id", "sid",
}

_IGNORE_COOKIE_PATTERNS = (
    re.compile(r"^TS[0-9a-f]{8}$", re.IGNORECASE),
    re.compile(r"^BIGipServer", re.IGNORECASE),
    re.compile(r"^ADRUM_", re.IGNORECASE),
    re.compile(r"^_ga", re.IGNORECASE),
    re.compile(r"^_gid$", re.IGNORECASE),
    re.compile(r"^_gat", re.IGNORECASE),
    re.compile(r"^__utm", re.IGNORECASE),
    re.compile(r"^userPref", re.IGNORECASE),
)


def _is_session_cookie(name: str) -> bool:
    lower = name.lower()
    if lower in _SESSION_COOKIE_NAMES:
        return True
    if "csrf" in lower or "xsrf" in lower:
        return False
    return any(s in lower for s in (
        "session", "jsession", "auth", "token", "sid",
    ))


def _is_noise_cookie(name: str) -> bool:
    return any(p.search(name) for p in _IGNORE_COOKIE_PATTERNS)


class CookieCheck(BaseCheck):
    name = "cookie"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            cookies = await context.cookies(url)
        except Exception:
            return out
        if not cookies:
            return out

        seen = set()
        filtered = []
        for c in cookies:
            name = c.get("name", "")
            if not name or name in seen:
                continue
            if _is_noise_cookie(name):
                continue
            seen.add(name)
            filtered.append(c)

        if not filtered:
            return out

        insecure_secure = [c for c in filtered if not c.get("secure")]
        insecure_httponly = [c for c in filtered if not c.get("httpOnly")]
        no_samesite = [
            c for c in filtered
            if (c.get("sameSite") or "").lower()
            in ("", "none", "unspecified")
        ]

        out.extend(self._build_findings(
            url, insecure_secure, flag="secure",
            cwe="CWE-614",
            rule_id="COOKIE:missing-secure",
            session_msg="Session cookie(s) missing the Secure flag",
            non_session_msg="Cookie(s) missing the Secure flag",
            mitigation=(
                "Set the Secure flag on all cookies, especially "
                "session cookies, so they are only transmitted "
                "over HTTPS."
            ),
        ))
        out.extend(self._build_findings(
            url, insecure_httponly, flag="httpOnly",
            cwe="CWE-1004",
            rule_id="COOKIE:missing-httponly",
            session_msg="Session cookie(s) missing the HttpOnly flag",
            non_session_msg="Cookie(s) missing the HttpOnly flag",
            mitigation=(
                "Set HttpOnly on all cookies that do not need to "
                "be read by JavaScript, especially session cookies."
            ),
        ))
        out.extend(self._build_findings(
            url, no_samesite, flag="sameSite",
            cwe="CWE-1275",
            rule_id="COOKIE:missing-samesite",
            session_msg="Session cookie(s) missing a SameSite attribute",
            non_session_msg="Cookie(s) missing a SameSite attribute",
            mitigation=(
                "Set SameSite=Strict or SameSite=Lax on all "
                "cookies that do not need to be sent cross-site."
            ),
            session_severity="MEDIUM",
            non_session_severity="LOW",
        ))
        return out

    @staticmethod
    def _build_findings(
        url: str,
        cookies: List[dict],
        flag: str,
        cwe: str,
        rule_id: str,
        session_msg: str,
        non_session_msg: str,
        mitigation: str,
        session_severity: str = "HIGH",
        non_session_severity: str = "MEDIUM",
    ) -> List[Finding]:
        out: List[Finding] = []
        if not cookies:
            return out

        session_names = sorted(
            c["name"] for c in cookies
            if _is_session_cookie(c["name"])
        )
        non_session_names = sorted(
            c["name"] for c in cookies
            if not _is_session_cookie(c["name"])
        )

        if session_names:
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id=f"{rule_id}:session",
                category="Insecure Cookie",
                url=url,
                severity=session_severity,
                confidence="HIGH",
                confidence_score=100,
                cwe=[cwe],
                owasp=["A05:2021"],
                description=(
                    f"{len(session_names)} {session_msg}: "
                    f"{', '.join(session_names)}"
                ),
                evidence=(
                    f"Session cookies without {flag}: "
                    + ", ".join(session_names)
                ),
                evidence_type=EvidenceType.STATIC.value,
                mitigation=mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                severity_locked=True,
            ))

        if non_session_names:
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id=f"{rule_id}:other",
                category="Insecure Cookie",
                url=url,
                severity=non_session_severity,
                confidence="HIGH",
                confidence_score=100,
                cwe=[cwe],
                owasp=["A05:2021"],
                description=(
                    f"{len(non_session_names)} {non_session_msg}: "
                    f"{', '.join(non_session_names)}"
                ),
                evidence=(
                    f"Cookies without {flag}: "
                    + ", ".join(non_session_names)
                ),
                evidence_type=EvidenceType.STATIC.value,
                mitigation=mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                severity_locked=True,
            ))
        return out