"""GraphQL introspection check.

Per-page. Detects GraphQL endpoints and tries the standard
introspection query. Introspection enabled in production leaks the
schema and is flagged as an information disclosure finding.

Proof-of-concept screenshots are skipped. The evidence for an
introspection finding is the JSON schema returned by the endpoint,
not the browser state. Capturing a screenshot would produce a
picture of whatever page happens to be loaded, which is unrelated
to the finding.

CHANGED — WAF-aware payloads
----------------------------
``waf_name`` is now passed to ``build_payload_set`` so the
vendored WAF-specific introspection payloads (if any are present
in the index) are included. The current index has no
``graphql_introspection`` WAF buckets, so this is a no-op today,
but the wiring is in place so the check benefits automatically
when the index gains those entries.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type
from dast.injectors.waf_context import detected_waf     # NEW

from .base_check import BaseCheck


_ENDPOINT_CANDIDATES = ("/graphql", "/api/graphql", "/v1/graphql")


class GraphqlCheck(BaseCheck):
    name = "graphql"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # CHANGED — pass waf_name for consistency; currently a
        # no-op because the index has no WAF buckets for this
        # attack type.
        payloads = build_payload_set(
            "graphql_introspection",
            waf_name=detected_waf(self.config),
        )

        for path in _ENDPOINT_CANDIDATES:
            endpoint = origin + path
            for payload in payloads[:2]:
                try:
                    resp = await context.request.post(
                        endpoint,
                        data=payload,
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                        },
                        timeout=8000,
                        max_redirects=0,
                    )
                    body = await resp.text()
                except Exception:
                    continue

                if not body or "error" in body.lower()[:80]:
                    if '"data"' not in body:
                        continue

                result = self.confirmer.confirm(
                    "graphql_introspection", payload, body, "", 0, 0,
                )
                if not result.confirmed:
                    continue

                vt = get_vuln_type("graphql_introspection")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:GRAPHQL_INTROSPECTION-CONFIRMED",
                    category=vt.label,
                    url=endpoint,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=result.evidence,
                    evidence=f"Introspection enabled at {endpoint}",
                    evidence_type=EvidenceType.VISUAL.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[endpoint],
                    poc_screenshot=None,
                ))
                return out

        return out