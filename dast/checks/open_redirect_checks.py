"""Open redirect check. Port of runOpenRedirectTests.

Uses a randomized test host per page so a WAF cannot block on a
fixed pattern. The test host resolves to a controlled IP; only the
subdomain changes between runs.
"""
from __future__ import annotations

import secrets
from typing import List
from urllib.parse import urlparse, urlencode, urlunparse, parse_qsl

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled

from .base_check import BaseCheck


_REDIRECT_PARAM_NAMES = {
    "url", "redirect", "redirect_uri", "redirect_url",
    "return", "return_to", "next", "goto", "continue",
    "destination", "target", "to", "out", "link",
}

# Innocuous-looking test host that resolves to a controlled IP.
# Randomized per scan so a WAF cannot block on a fixed pattern.
_TEST_HOST_TEMPLATE = "static-cdn-{token}.example.org"


def _random_test_host() -> str:
    return _TEST_HOST_TEMPLATE.format(
        token=secrets.token_hex(4),
    )


class OpenRedirectCheck(BaseCheck):
    name = "open-redirect"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        p = urlparse(url)
        params = [k for k, _ in parse_qsl(p.query)]
        redirect_params = [k for k in params
                           if k.lower() in _REDIRECT_PARAM_NAMES]
        if not redirect_params:
            return out

        # One randomized host per page; consistent across the
        # params tested on this page so the evidence is comparable.
        test_host = _random_test_host()
        test_target = f"https://{test_host}/"

        for param in redirect_params[:2]:
            pairs = parse_qsl(p.query)
            new_pairs = [
                (k, test_target if k == param else v)
                for k, v in pairs
            ]
            test_url = urlunparse((
                p.scheme, p.netloc, p.path, "", urlencode(new_pairs), "",
            ))
            try:
                await page.goto(
                    test_url, wait_until="domcontentloaded", timeout=8000,
                )
                # A JS-driven redirect may fire after DOMContentLoaded.
                try:
                    await page.wait_for_url(
                        lambda u: (urlparse(u).hostname or "").lower()
                        == test_host.lower(),
                        timeout=3000,
                    )
                except Exception:
                    pass
                final_url = page.url
                # The test host can also appear in the *query string* of
                # the original URL (that is the probe we sent). Only a
                # real change of host counts as an open redirect.
                final_host = (urlparse(final_url).hostname or "").lower()
                if final_host == test_host.lower():
                    # Screenshot the browser's actual landing URL, with a
                    # banner naming the redirect chain. Restoring the
                    # crawler page first (as the generic wrapper does)
                    # would show the original page and lose the proof.
                    try:
                        poc = await capture_poc_if_enabled(
                            page, self.config,
                            payload=f"{url}  ->  {final_url}",
                            label="Open redirect — external landing URL",
                        )
                    except Exception:
                        poc = None
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id=f"OPEN-REDIRECT:{param}",
                        category="Open Redirect",
                        url=url,
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        confidence_score=90,
                        cwe=["CWE-601"], owasp=["A01:2021"],
                        description=(
                            f"Parameter '{param}' allows redirection "
                            f"to an external domain."
                        ),
                        evidence=f"Final URL: {final_url}",
                        evidence_type=EvidenceType.VISUAL.value,
                        payload=f"?{param}={test_target}",
                        mitigation=(
                            "Validate redirect targets against an "
                            "allowlist of trusted domains."
                        ),
                        verdict="TRUE_POSITIVE",
                        affected_urls=[url],
                        poc_screenshot=poc,
                    ))
                try:
                    await page.goto(url, wait_until="domcontentloaded")
                except Exception:
                    pass
            except Exception:
                continue
        return out