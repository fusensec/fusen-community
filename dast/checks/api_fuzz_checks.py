"""Optional API fuzzing check.

Mutates query parameters of already-discovered URLs with a small set of
probe payloads and reports 5xx responses or unambiguous reflection.
Disabled by default; enable with ``fuzz.enabled: true`` in the DAST YAML.
"""
from __future__ import annotations

from typing import List
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck

PROBES = [
    "'", "\"", "<<FUZZ>>", "${7*7}", "../../etc/passwd", "1' OR '1'='1",
]


class ApiFuzzCheck(BaseCheck):
    name = "api-fuzz"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if not bool(getattr(self.config, "fuzz_enabled", False)):
            return []
        limit = int(getattr(self.config, "fuzz_max_requests", 200))
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not pairs:
            return []
        out: List[Finding] = []
        sent = 0
        for key, original in pairs:
            for probe in PROBES:
                if sent >= limit:
                    return out
                mutated = [(k, probe if k == key else v) for k, v in pairs]
                target = urlunparse(parsed._replace(query=urlencode(mutated)))
                try:
                    resp = await context.request.get(target, timeout=15000)
                except Exception:
                    continue
                sent += 1
                body = await resp.text()
                if resp.status >= 500:
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="DAST:API-FUZZ-5XX",
                        category="API fuzzing",
                        url=target,
                        severity="HIGH",
                        confidence="MEDIUM",
                        description=(
                            f"API returned HTTP {resp.status} when parameter "
                            f"'{key}' was set to '{probe}'."
                        ),
                        evidence=(body or "")[:1000],
                        evidence_type=EvidenceType.STATIC.value,
                        references=[],
                        reasoning="",
                    ))
                elif "<<FUZZ>>" in body or "${7*7}" in body and "49" not in body:
                    out.append(Finding(
                        source=FindingSource.DAST.value,
                        rule_id="DAST:API-FUZZ-REFLECTION",
                        category="API fuzzing",
                        url=target,
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        description=(
                            f"Probe payload reflected unencoded in parameter "
                            f"'{key}'."
                        ),
                        evidence=(body or "")[:1000],
                        evidence_type=EvidenceType.STATIC.value,
                        references=[],
                        reasoning="",
                    ))
        return out
