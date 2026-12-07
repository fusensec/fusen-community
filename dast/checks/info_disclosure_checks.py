"""Information disclosure check.

Two classes of match:

  * **Configuration / version pages** — phpinfo(), Apache mod_status,
    Tomcat Manager, framework debug pages. These are static pages
    that disclose full server configuration.

  * **Error output** — stack traces, Python tracebacks, PHP fatal
    errors, ASP.NET verbose errors. These appear in responses when
    a runtime exception reaches the client.

PHP's phpinfo() output wraps the version string in ``<pre>`` tags.
The check strips HTML before matching so the patterns survive.
"""
from __future__ import annotations

import re
from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


_CONFIG_PATTERNS = [
    (re.compile(r"<title>\s*phpinfo\(\)\s*</title>", re.IGNORECASE),
     "phpinfo() page exposed", "LOW"),
    (re.compile(r"PHP Version\s+\d+\.\d+", re.IGNORECASE),
     "PHP version disclosed", "LOW"),
    (re.compile(
        r"(Server API|Loaded Configuration File|"
        r"Configuration File \(php\.ini\) Path)",
        re.IGNORECASE,
    ), "PHP configuration exposed", "LOW"),
    (re.compile(r"<title>\s*Apache Status\s*</title>", re.IGNORECASE),
     "Apache mod_status exposed", "MEDIUM"),
    (re.compile(r"<title>\s*Tomcat Manager\s*</title>", re.IGNORECASE),
     "Tomcat Manager exposed", "MEDIUM"),
    (re.compile(r"<title>\s*Django[^<]*debug[^<]*</title>",
                re.IGNORECASE),
     "Django debug page exposed", "HIGH"),
]

_ERROR_PATTERNS = [
    (re.compile(r"stack trace:|stacktrace:|at java\.|at org\.|at com\.",
                re.IGNORECASE), "Stack trace"),
    (re.compile(r"Traceback \(most recent call last\)",
                re.IGNORECASE), "Python traceback"),
    (re.compile(r"<b>Fatal error</b>:", re.IGNORECASE),
     "PHP fatal error"),
    (re.compile(r"ASP\.NET is configured to show verbose error",
                re.IGNORECASE), "ASP.NET verbose error"),
]


_TAG_RE = re.compile(r"<[^>]+>")


class InfoDisclosureCheck(BaseCheck):
    name = "info-disclosure"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        try:
            content = await page.content()
        except Exception:
            return []

        # --- Config pages: match against raw HTML (titles matter) ---
        for pattern, desc, sev in _CONFIG_PATTERNS:
            if pattern.search(content):
                return [Finding(
                    source=FindingSource.DAST.value,
                    rule_id="INFO-DISCLOSURE:config",
                    category="Info Disclosure",
                    url=url,
                    severity=sev,
                    confidence="HIGH",
                    confidence_score=95,
                    cwe=["CWE-200"], owasp=["A05:2021"],
                    description=f"Page exposes {desc}.",
                    evidence=f"Match: {desc}",
                    evidence_type=EvidenceType.VISUAL.value,
                    mitigation=(
                        "Remove or restrict access to diagnostic and "
                        "configuration pages in production. Deny "
                        "access to /phpinfo.php, /server-status, "
                        "/manager/html, and similar."
                    ),
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                )]

        # --- Error output: match against text with tags stripped ---
        text = _TAG_RE.sub(" ", content)
        for pattern, desc in _ERROR_PATTERNS:
            if pattern.search(text):
                return [Finding(
                    source=FindingSource.DAST.value,
                    rule_id="INFO-DISCLOSURE",
                    category="Info Disclosure",
                    url=url,
                    severity="LOW",
                    confidence="MEDIUM",
                    confidence_score=80,
                    cwe=["CWE-200"], owasp=["A05:2021"],
                    description=f"Page contains {desc}.",
                    evidence=f"Match: {desc}",
                    evidence_type=EvidenceType.VISUAL.value,
                    mitigation=(
                        "Disable stack traces and version strings in "
                        "production."
                    ),
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                )]

        return []