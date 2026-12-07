"""Clear-text password submission check. Port of runClearTextTests."""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse, urljoin

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


class CleartextCheck(BaseCheck):
    name = "cleartext"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        try:
            result = await page.evaluate(
                """() => {
                    const pw = document.querySelector(
                        'input[type="password"]');
                    if (!pw) return null;
                    const form = pw.closest('form');
                    const action = form?.getAttribute('action')
                        || location.href;
                    let actionUrl;
                    try { actionUrl = new URL(action, location.href); }
                    catch { return null; }
                    if (actionUrl.protocol !== 'http:') return null;
                    return {
                        formAction: actionUrl.href,
                        formMethod: (form?.getAttribute('method') || 'GET')
                            .toUpperCase(),
                    };
                }"""
            )
        except Exception:
            return []

        if not result:
            return []

        return [Finding(
            source=FindingSource.DAST.value,
            rule_id="CLEARTEXT:password",
            category="Cleartext",
            url=url,
            severity="HIGH",
            confidence="HIGH",
            confidence_score=100,
            cwe=["CWE-319"], owasp=["A02:2021"],
            description=(
                f"Password submitted over HTTP "
                f"({result['formMethod']} {result['formAction']})."
            ),
            evidence=f"Form: {result['formAction']}",
            evidence_type=EvidenceType.STATIC.value,
            mitigation=(
                "Enforce HTTPS end-to-end. Redirect all HTTP traffic "
                "to HTTPS."
            ),
            verdict="TRUE_POSITIVE",
            affected_urls=[url],
        )]