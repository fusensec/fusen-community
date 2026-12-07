"""Insecure deserialization check.

Per-page. Submits serialized-object payloads to any cookie or
query parameter whose value looks like a serialized blob (base64
with leading magic, PHP `O:`, Java `rO0`, Python pickle
signatures). A confirmation means the app attempted to
deserialize attacker-controlled data.

The evidence is the server's deserialization error response, not
the browser state. Screenshots are skipped.

CHANGED — WAF-aware payloads
----------------------------
The vendored payload index ships WAF-specific deserialization
variants. They were unreachable before because the payload build
did not pass ``waf_name``. The one-line fix is below.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse, urlencode, urlunparse, parse_qsl

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type
from dast.injectors.waf_context import detected_waf     # NEW

from .base_check import BaseCheck


_SERIALIZED_HINTS = (
    re.compile(r"^rO0[A-Za-z0-9+/=]+$"),
    re.compile(r"^O:\d+:\""),
    re.compile(r"^a:\d+:\{"),
    re.compile(r"^gAS"),
    re.compile(r"^BAh"),
    re.compile(r"^cos\n"),
)


def _looks_serialized(value: str) -> bool:
    if not value or len(value) < 6:
        return False
    return any(p.match(value) for p in _SERIALIZED_HINTS)


class DeserializationCheck(BaseCheck):
    name = "deserialization"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        candidates: list[tuple[str, str, str]] = []

        try:
            for c in await context.cookies(url):
                if _looks_serialized(c.get("value", "")):
                    candidates.append(
                        ("cookie", c["name"], c["value"]),
                    )
        except Exception:
            pass

        parsed = urlparse(url)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if _looks_serialized(v):
                candidates.append(("param", k, v))

        if not candidates:
            return out

        # CHANGED — pass waf_name so vendored WAF-specific
        # deserialization payloads are included.
        payloads = build_payload_set(
            "deserialization",
            waf_name=detected_waf(self.config),
        )

        for kind, name, _original in candidates[:2]:
            for payload in payloads[:2]:
                try:
                    if kind == "cookie":
                        cookies = await context.cookies(url)
                        saved = [dict(c) for c in cookies]
                        mutated = [dict(c) for c in cookies]
                        for c in mutated:
                            if c["name"] == name:
                                c["value"] = payload
                        await context.add_cookies(mutated)
                        try:
                            resp = await context.request.get(
                                url, timeout=8000,
                            )
                        finally:
                            # Restore before the next probe/check sees
                            # the context — a poisoned serialized cookie
                            # would otherwise break the whole session.
                            await context.add_cookies(saved)
                    else:
                        pairs = parse_qsl(
                            parsed.query, keep_blank_values=True,
                        )
                        new_pairs = [
                            (k, payload if k == name else v)
                            for k, v in pairs
                        ]
                        test_url = urlunparse((
                            parsed.scheme, parsed.netloc, parsed.path,
                            "", urlencode(new_pairs), "",
                        ))
                        resp = await context.request.get(
                            test_url, timeout=8000,
                        )
                    body = await resp.text()
                except Exception:
                    continue

                result = self.confirmer.confirm(
                    "deserialization", payload, body, "", 0, 0,
                )
                if not result.confirmed:
                    continue

                vt = get_vuln_type("deserialization")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:DESERIALIZATION-CONFIRMED",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=result.evidence,
                    evidence=(
                        f"Serialized payload accepted in {kind} "
                        f"'{name}'"
                    ),
                    evidence_type=EvidenceType.VISUAL.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    poc_screenshot=None,
                ))
                return out

        return out