"""Directory listing check. Port of runDirListingTests."""
from __future__ import annotations

from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


class DirListingCheck(BaseCheck):
    name = "dir-listing"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        try:
            content = await page.content()
        except Exception:
            return []
        import re
        if re.search(
            r"<title>\s*Index of /[^<]*</title>"
            r"|<h1>\s*Index of /[^<]*</h1>",
            content, re.IGNORECASE,
        ):
            return [Finding(
                source=FindingSource.DAST.value,
                rule_id="DIR-LISTING:enabled",
                category="Dir Listing",
                url=url,
                severity="MEDIUM",
                confidence="HIGH",
                confidence_score=100,
                cwe=["CWE-548"], owasp=["A05:2021"],
                description=f"Directory listing enabled at {url}.",
                evidence="Page contains 'Index of /' heading",
                evidence_type=EvidenceType.VISUAL.value,
                mitigation=(
                    "Disable directory autoindex in the web server "
                    "configuration."
                ),
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
            )]
        return []