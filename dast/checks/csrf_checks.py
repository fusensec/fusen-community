"""CSRF token presence check.

Detects POST forms that carry inputs but no CSRF token. CWE-352 is
the only correct CWE for cross-site request forgery.

Evidence/description consistency
--------------------------------
``description`` and ``evidence`` both use ``action or url`` as the
form action so downstream dedup (``_extract_form_action`` in
``dast/scanner.py``) can pull the same value out of either field.
The previous version used ``"(same page)"`` in evidence, which
meant dedup fell back to a text hash and could silently merge two
different forms whose opening characters happened to match.
"""
from __future__ import annotations

from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


class CsrfCheck(BaseCheck):
    name = "csrf"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            forms = await page.evaluate(
                """() => {
                    return Array.from(document.querySelectorAll('form'))
                        .map(form => {
                            const method = (form.getAttribute('method')
                                || 'GET').toUpperCase();
                            const inputs = form.querySelectorAll(
                                'input, textarea, select');
                            const hasToken = Array.from(inputs).some(el => {
                                const name = (el.name || '').toLowerCase();
                                const id = (el.id || '').toLowerCase();
                                return /csrf|xsrf|authenticity|_token|requestverification|anticsrf|nonce/
                                    .test(name + ' ' + id);
                            });
                            return {
                                action: form.getAttribute('action') || '',
                                method, hasToken,
                                inputCount: inputs.length,
                            };
                        })
                        .filter(f => f.method === 'POST' && f.inputCount > 0);
                }"""
            )
        except Exception:
            return out

        for form in forms:
            if not form["hasToken"]:
                # Same fallback for both fields so dedup can pull the
                # form action out of either one.
                action = form["action"] or url
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="CSRF:missing-token",
                    category="CSRF",
                    url=url,
                    # Absence of a CSRF token is an observation, not a
                    # demonstrated exploit. Keep it at MEDIUM like the
                    # missing-header findings, and lock it so severity
                    # reconciliation cannot raise it later.
                    severity="MEDIUM",
                    severity_locked=True,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=["CWE-352"],
                    owasp=["A01:2021"],
                    description=(
                        f"POST form at '{action}' has "
                        f"{form['inputCount']} input(s) but no CSRF token."
                    ),
                    evidence=f"Form: {action}",
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=(
                        "Implement per-session CSRF tokens on all "
                        "state-changing forms. Use SameSite=Strict cookies."
                    ),
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                ))
        return out