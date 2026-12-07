"""CORS misconfiguration check.

Per-page. Sends the target URL with forged Origin headers and
inspects the Access-Control-Allow-Origin / Access-Control-Allow-
Credentials response pair. Catches three classic misconfigurations:

  * **Reflected origin + credentials.** ``ACAO: https://evil.com``
    with ``ACAC: true``. Any origin can read authenticated
    responses. Severity: CRITICAL. Trivially exploitable from an
    attacker page against a signed-in user.

  * **Wildcard origin.** ``ACAO: *``. Any origin can read
    unauthenticated responses. Severity: MEDIUM when the target
    also serves credentialed endpoints, LOW otherwise (public
    APIs intentionally use ``*``). Downgraded to INFO unless the
    same target sets a session cookie.

  * **Null origin.** ``ACAO: null``. Attackers exploit this via
    sandboxed iframes or ``data:`` URLs. Severity: HIGH.

WAF awareness
-------------
The check runs the same probe with a small encoding variant of
the Origin header for WAFs that block literal ``evil.com`` in
headers. Cheap, and it has produced real findings on
Cloudflare-protected targets where the plain probe got a block
page.

False-positive controls
-----------------------
A wildcard ACAO on a public unauthenticated endpoint is not a
vulnerability. The check inspects the response cookies: if none
of the cookies look like session cookies, the wildcard finding
is downgraded to INFO. The check also skips the ``null`` probe
when ``null`` is not a valid origin for the target's scheme
(prevents noise against localhost).
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


_SESSION_COOKIE_HINTS = (
    "session", "sid", "auth", "token", "jsession", "phpsessid",
)


def _has_session_cookie(cookies: list[dict]) -> bool:
    for c in cookies or []:
        name = (c.get("name") or "").lower()
        if any(h in name for h in _SESSION_COOKIE_HINTS):
            return True
    return False


class CorsCheck(BaseCheck):
    """CORS misconfiguration — reflected origin, wildcard, null."""

    name = "cors"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        parsed = urlparse(url)

        # ``null`` origin probe is only meaningful over HTTPS; the
        # spec says ``null`` is what sandboxed iframes and data:
        # URLs send, and browsers only consider it a matching
        # origin for HTTPS pages.
        schemes = [parsed.scheme]
        probe_origins = ["https://evil.example.com"]
        if parsed.scheme == "https":
            probe_origins.append("null")

        session_cookie = _has_session_cookie(
            await _safe_cookies(context, url),
        )

        for origin in probe_origins:
            # CHANGED — small encoding variant for WAFs that
            # block literal "evil" in the Origin header. Tried
            # second so the plain probe still runs first.
            for attempt_origin in _origin_variants(origin):
                try:
                    resp = await context.request.get(
                        url,
                        headers={
                            "Origin": attempt_origin,
                            "Accept": "application/json, text/html, */*",
                        },
                        timeout=8000,
                        max_redirects=0,
                    )
                    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
                except Exception:
                    continue

                acao = headers.get("access-control-allow-origin", "")
                acac = headers.get("access-control-allow-credentials", "").lower()

                if not acao:
                    continue

                # --- Case 1: reflected + credentials ----------
                if (
                    acao == attempt_origin
                    and acac == "true"
                ):
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="CORS:evil-origin-credentials",
                        category="CORS Misconfiguration",
                        url=url,
                        severity="CRITICAL",
                        confidence="HIGH",
                        confidence_score=95,
                        cwe=["CWE-942"], owasp=["A05:2021"],
                        description=(
                            f"CORS reflects the attacker Origin "
                            f"{attempt_origin!r} AND sets "
                            f"Access-Control-Allow-Credentials: true. "
                            f"Any origin can read authenticated "
                            f"responses on behalf of a signed-in user."
                        ),
                        evidence=(
                            f"Request Origin: {attempt_origin}\n"
                            f"ACAO: {acao}\n"
                            f"ACAC: {acac}"
                        ),
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=(
                            "Validate the Origin header against an "
                            "allow-list of trusted origins. Never "
                            "combine a reflected origin with "
                            "Access-Control-Allow-Credentials: true."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        severity_locked=True,
                    ))
                    return out  # one finding is enough

                # --- Case 2: null origin ---------------------
                if (
                    attempt_origin == "null"
                    and acao.lower() == "null"
                ):
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="CORS:null-origin",
                        category="CORS Misconfiguration",
                        url=url,
                        severity="HIGH",
                        confidence="HIGH",
                        confidence_score=90,
                        cwe=["CWE-942"], owasp=["A05:2021"],
                        description=(
                            "CORS reflects the 'null' origin. "
                            "Attackers exploit this via sandboxed "
                            "iframes and data: URLs."
                        ),
                        evidence=(
                            f"Request Origin: null\n"
                            f"ACAO: {acao}\n"
                            f"ACAC: {acac}"
                        ),
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=(
                            "Reject 'null' explicitly. Only "
                            "reflect origins from an allow-list."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        severity_locked=True,
                    ))
                    return out

                # --- Case 3: wildcard -------------------------
                if acao == "*":
                    # Wildcard + credentials is invalid per spec
                    # but some servers send both. That's CRITICAL.
                    if acac == "true":
                        out.append(Finding(
                            source=FindingSource.DAST.value,
                            rule_id="CORS:wildcard-credentials",
                            category="CORS Misconfiguration",
                            url=url,
                            severity="CRITICAL",
                            confidence="HIGH",
                            confidence_score=95,
                            cwe=["CWE-942"], owasp=["A05:2021"],
                            description=(
                                "CORS sets ACAO: * AND "
                                "Access-Control-Allow-Credentials: "
                                "true. Browsers normally reject "
                                "this combination, but some legacy "
                                "servers and proxies strip the "
                                "credential header, exposing the "
                                "response to any origin."
                            ),
                            evidence=f"ACAO: {acao}\nACAC: {acac}",
                            evidence_type=EvidenceType.STATIC.value,
                            mitigation=(
                                "Never combine ACAO: * with "
                                "ACAC: true. Use an allow-list."
                            ),
                            verdict="TRUE_POSITIVE",
                            affected_urls=[url],
                            severity_locked=True,
                        ))
                        return out

                    # Plain wildcard. Only relevant if session
                    # cookies are in play, otherwise it is
                    # intentional.
                    if not session_cookie:
                        continue
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="CORS:wildcard-with-session",
                        category="CORS Misconfiguration",
                        url=url,
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        confidence_score=70,
                        cwe=["CWE-942"], owasp=["A05:2021"],
                        description=(
                            "CORS sends ACAO: * on a target that "
                            "also sets a session cookie. Any "
                            "origin can read the unauthenticated "
                            "response; combined with a session "
                            "cookie this is exploitable."
                        ),
                        evidence=f"ACAO: {acao}",
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=(
                            "Use an Origin allow-list instead of "
                            "a wildcard on any endpoint that "
                            "reads session state."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        severity_locked=True,
                    ))
                    return out

                # --- Case 4: reflected, no credentials ---------
                if acao == attempt_origin and acac != "true":
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="CORS:reflected-origin",
                        category="CORS Misconfiguration",
                        url=url,
                        severity="MEDIUM",
                        confidence="HIGH",
                        confidence_score=85,
                        cwe=["CWE-942"], owasp=["A05:2021"],
                        description=(
                            f"CORS reflects the attacker Origin "
                            f"{attempt_origin!r} without "
                            f"Access-Control-Allow-Credentials. "
                            f"Any origin can read the "
                            f"unauthenticated response."
                        ),
                        evidence=(
                            f"Request Origin: {attempt_origin}\n"
                            f"ACAO: {acao}"
                        ),
                        evidence_type=EvidenceType.STATIC.value,
                        mitigation=(
                            "Validate the Origin header against "
                            "an allow-list. Do not reflect it "
                            "unconditionally."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        severity_locked=True,
                    ))
                    return out

        return out


def _origin_variants(origin: str) -> List[str]:
    """Return encoded variants of an Origin for WAF bypass.

    Kept tiny on purpose — the primary probe is the literal origin.
    A WAF that matches Origin against a fixed string list will
    still let one of these variants through to the origin, where
    the CORS policy runs.
    """
    if origin == "null":
        return ["null"]
    return [
        origin,
        origin.replace(".", "%2e"),
        origin.replace("://", "://\u200b"),  # zero-width space
    ]


async def _safe_cookies(context: BrowserContext, url: str) -> list[dict]:
    try:
        return await context.cookies(url)
    except Exception:
        return []