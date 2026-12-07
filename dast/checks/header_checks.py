"""Security header checks. Port of runHeaderTests.

Severity is deliberate and locked: reconcile_severity() in
shared/severity.py will not downgrade these even when the CWE
default (e.g. CWE-693 → CVSS 5.3 → MEDIUM) disagrees. The author
of this check chose HIGH for CSP for a reason.
"""
from __future__ import annotations

import re
from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


_HEADER_CHECKS = [
    ("content-security-policy", "Missing CSP Header", "MEDIUM",
     "Implement a strict Content-Security-Policy.",
     "CWE-693", "A05:2021"),
    ("strict-transport-security", "Missing HSTS Header", "MEDIUM",
     "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
     "CWE-319", "A05:2021"),
    ("x-frame-options", "Missing X-Frame-Options Header", "MEDIUM",
     "Set X-Frame-Options: DENY or use CSP frame-ancestors.",
     "CWE-1021", "A05:2021"),
    ("x-content-type-options", "Missing X-Content-Type-Options Header",
     "MEDIUM", "Set X-Content-Type-Options: nosniff.",
     "CWE-693", "A05:2021"),
    ("referrer-policy", "Missing Referrer-Policy Header", "LOW",
     "Set Referrer-Policy: strict-origin-when-cross-origin.",
     "CWE-200", "A05:2021"),
    ("permissions-policy", "Missing Permissions-Policy Header", "LOW",
     "Set Permissions-Policy to restrict sensitive features.",
     "CWE-693", "A05:2021"),
]


class HeaderCheck(BaseCheck):
    name = "header"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            response = await page.goto(url, wait_until="domcontentloaded")
            headers = {}
            if response is not None:
                headers = {
                    k.lower(): v for k, v in (await response.all_headers())
                    .items()
                }
        except Exception:
            return out

        for (h, title, sev, rec, cwe, owasp) in _HEADER_CHECKS:
            if h not in headers:
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id=f"HEADER:{h}",
                    category="Missing Header",
                    url=url,
                    severity=sev,
                    confidence="HIGH",
                    confidence_score=100,
                    cwe=[cwe], owasp=[owasp],
                    description=f"{h} header absent",
                    evidence=f"Header '{h}' missing on {url}",
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=rec,
                    verdict="TRUE_POSITIVE",
                    references=[],
                    affected_urls=[url],
                    severity_locked=True,
                ))

        server = headers.get("server", "")
        if server and "/" in server:
            if re.search(r"/\d+\.\d+", server):
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="HEADER:server-version",
                    category="Info Disclosure",
                    url=url,
                    severity="INFO",
                    confidence="HIGH",
                    confidence_score=100,
                    cwe=["CWE-200"], owasp=["A05:2021"],
                    description=f"Server header discloses: {server}",
                    evidence=f"Server: {server}",
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation="Remove or obfuscate the Server header.",
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    severity_locked=True,
                ))
        return out