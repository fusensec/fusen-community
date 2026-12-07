"""Password reset poisoning via forged Host header.

Many "forgot password" flows build the reset link in the email by
reading the request's ``Host`` header (``https://{Host}/reset?token=...``)
instead of a server-side configured base URL. An attacker submits
the victim's email with a forged ``Host``; the victim receives a
legitimate-looking email whose reset link points at the attacker's
domain. The victim clicks it, the attacker's server logs the token,
and the attacker completes the reset before the victim notices.

The response to the "forgot password" request almost never contains
the poisoned link itself (it went out over email), so this is
fundamentally a blind attack. Two confirmation paths:

  * **OOB (preferred).** The Host header is set to
    ``<correlation-id>.<oob-domain>``. If the target's mail-sending
    code actually builds a URL from the Host header and that URL is
    rendered anywhere downstream the scanner can observe (a
    tracking pixel, a redirect, or — if the collaborator also sees
    inbound SMTP/HTTP from the app server itself resolving/
    connecting to that host while building the email) a callback
    confirms it. Pending until the OOB poller runs, same pattern as
    the other blind checks in this package.

  * **In-band fallback (OOB disabled).** Weaker, but free: some
    frameworks immediately 30x redirect using the same
    Host-derived base URL they would have put in the email (a
    "password reset requested, redirecting to confirmation page"
    pattern), or echo it in a non-email part of the response (a
    "we sent a link to {computed_url}" confirmation banner). If the
    forged host shows up in the ``Location`` header or response
    body of the *immediate* response, that is direct evidence the
    same poisoned base URL was available to build the email with.

Discovery
---------
Page-scoped, but endpoint discovery does not depend on the current
page at all beyond its hostname — "forgot password" is reachable
from pages that never link to it. Candidate paths are tried
directly; a page-level form scan is layered on top in case the
app uses a path outside the candidate list.
"""
from __future__ import annotations

import logging
from typing import List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_CANDIDATE_PATHS = (
    "/forgot-password", "/forgot_password", "/password/forgot",
    "/reset-password", "/reset_password", "/password/reset",
    "/account/forgot-password", "/account/recover",
    "/users/password", "/users/password/new",
    "/api/auth/forgot-password", "/api/forgot-password",
    "/api/password/forgot", "/password-reset",
)

_FORM_HINT_WORDS = (
    "forgot", "reset password", "recover", "forgot password",
    "reset your password",
)

_EVIL_HOST = "evil-reset-poisoning.example.com"

_RESET_EMAIL_FIELDS = ("email", "username", "login", "identifier")


def _looks_like_not_found(status: int) -> bool:
    return status in (404, 410) or status >= 500


async def _discover_from_page(page: Page) -> List[str]:
    """Return reset-form action URLs found on the current page."""
    try:
        forms = await page.evaluate(
            """() => Array.from(document.querySelectorAll('form'))
                .map(f => ({
                    action: f.getAttribute('action') || '',
                    text: (f.innerText || '').toLowerCase(),
                }))"""
        )
    except Exception:
        return []

    out = []
    for f in forms or []:
        text = f.get("text", "")
        if any(h in text for h in _FORM_HINT_WORDS):
            action = (f.get("action") or "").strip()
            if action:
                out.append(action)
    return out


class PasswordResetPoisoningCheck(BaseCheck):
    """Host header poisoning of the password-reset flow."""

    name = "password-reset-poisoning"

    def __init__(self, config, oob_correlator=None):
        super().__init__(config)
        self.oob_correlator = oob_correlator
        self._tested_hosts: set = set()

    def _oob_enabled(self) -> bool:
        return bool(
            getattr(self.config, "oob", None)
            and self.config.oob.enabled
            and self.oob_correlator is not None
        )

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        if target_host in self._tested_hosts:
            return out

        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        candidates = list(_CANDIDATE_PATHS)
        for action in await _discover_from_page(page):
            if action.startswith("http"):
                p = urlparse(action)
                if p.netloc and p.netloc != parsed.netloc:
                    continue
                candidates.append(p.path or "/")
            else:
                candidates.append(action)

        seen_paths: set = set()
        endpoint = None
        for path in candidates:
            if not path.startswith("/"):
                path = "/" + path
            if path in seen_paths:
                continue
            seen_paths.add(path)

            probe_url = base + path
            try:
                resp = await context.request.get(
                    probe_url, timeout=6000, max_redirects=1,
                )
            except Exception:
                continue
            if _looks_like_not_found(resp.status):
                continue
            endpoint = probe_url
            break

        # Mark this host attempted regardless of outcome so a
        # large crawl doesn't re-probe the same endpoint from
        # every page.
        self._tested_hosts.add(target_host)

        if endpoint is None:
            return out

        finding = await self._fire(context, endpoint)
        if finding is not None:
            out.append(finding)
        return out

    async def _fire(
        self, context: BrowserContext, endpoint: str,
    ) -> Optional[Finding]:
        """Probe ``endpoint`` with a forged Host header.

        Reflection in the *immediate* response is the primary
        signal and is checked whether or not OOB is enabled: the
        server building this response read the Host header and put
        it somewhere observable right now, with no third party
        involved. That is real, synchronous evidence that the same
        value is available when the reset email is built.

        The OOB registration below it is a secondary, low-confidence
        signal only — unlike blind XXE/SSRF/RCE/SQLi, nothing in
        this pipeline plays the role of "victim clicking the email
        link", so a callback on this correlation ID would require
        the app's own mail-sending code to make an outbound
        connection while *building* the link (rare, but some
        frameworks do an eager link-preview fetch). It should not
        be read as "this class is OOB-confirmed" the way the
        synchronous classes are.
        """
        vt = get_vuln_type("password_reset_poisoning")
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"

        body_fields = {
            field: "fusen-scan-probe@example.com"
            for field in _RESET_EMAIL_FIELDS
        }

        if self._oob_enabled():
            correlation_id = (
                self.oob_correlator.client.generate_correlation_id()
            )
            poisoned_host = self.oob_correlator.client.oob_host(
                correlation_id,
            )
        else:
            correlation_id = None
            poisoned_host = _EVIL_HOST

        try:
            resp = await context.request.post(
                endpoint,
                form=body_fields,
                headers={"Host": poisoned_host},
                timeout=10000,
                max_redirects=0,
            )
            location = resp.headers.get("location", "") or ""
            try:
                resp_body = await resp.text()
            except Exception:
                resp_body = ""
        except Exception as e:
            logger.debug(
                "Password reset poisoning: request to %s failed: %s",
                endpoint, e,
            )
            return None

        # Primary signal: the forged host reflected anywhere in the
        # immediate response. Works the same way regardless of
        # whether OOB is enabled — ``poisoned_host`` is whichever
        # value was actually sent above.
        needle = poisoned_host.lower()
        evidence_hit = None
        if needle in location.lower():
            evidence_hit = f"Location: {location[:200]}"
        elif needle in (resp_body or "").lower():
            idx = resp_body.lower().find(needle)
            evidence_hit = (
                "Body: ..." + resp_body[max(0, idx - 40):idx + 80]
            )

        if evidence_hit is not None:
            return Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:PASSWORD_RESET_POISONING-CONFIRMED",
                category=vt.label,
                url=endpoint,
                field_name="Host",
                severity=vt.default_severity,
                confidence="MEDIUM",
                confidence_score=75,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"The forged Host header ({poisoned_host}) used "
                    f"to request a password reset was reflected "
                    f"back by the immediate response, indicating "
                    f"the server builds the reset URL from the "
                    f"Host header. The same poisoned URL is very "
                    f"likely used in the reset email sent to the "
                    f"victim."
                ),
                evidence=(
                    f"POST {endpoint}\nHost: {poisoned_host}\n"
                    f"{evidence_hit}"
                ),
                evidence_type=EvidenceType.VISUAL.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[endpoint],
                payload=poisoned_host,
            )

        # No reflection. Without OOB there is nothing further to
        # try. With OOB, register a low-confidence pending finding
        # — see the docstring above for why this rarely resolves.
        if not self._oob_enabled():
            return None

        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:PASSWORD_RESET_POISONING-CONFIRMED",
            category=vt.label,
            url=endpoint,
            field_name="Host",
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                f"Submitted a password-reset request to {endpoint} "
                f"with Host: {poisoned_host}. No reflection in the "
                f"immediate response; awaiting an out-of-band "
                f"callback (unlikely — see exploitation_steps)."
            ),
            evidence=(
                f"POST {endpoint}\nHost: {poisoned_host}\n"
                f"Response: {resp.status if 'resp' in locals() else ''}"
            ),
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[endpoint],
            payload=poisoned_host,
            exploitation_steps=[
                f"Submit the 'forgot password' form at {endpoint} "
                f"with Host: {poisoned_host}.",
                "If the server builds the reset link from the Host "
                "header, it will embed this host in the email sent "
                "to the victim.",
                "A callback here requires the app's own "
                "link-building or mail-sending code to resolve or "
                "connect to the forged host while constructing the "
                "email — not a victim clicking the link, which this "
                "scanner cannot observe. Treat a lack of callback "
                "as inconclusive, not as a clean result; confirm "
                "manually by checking the actual email content.",
            ],
        )
        # Pass the ID that was actually embedded in the forged Host header,
        # otherwise the correlator generates a different one and a callback
        # for the sent payload can never resolve this finding.
        self.oob_correlator.register_injection(
            finding, scan_id,
            vuln_class="password_reset_poisoning",
            correlation_id=correlation_id,
        )
        return finding
