"""CSV formula injection check.

Per-page. Submits CSV-formula payloads to form fields that are
likely to end up in an exported report, then confirms that the
payload was stored without modification. This is an
injection-at-export finding: the actual exploitation happens when
an operator opens the exported CSV in Excel or Sheets.

Confidence gate
---------------
The confirmer returns confidence 55 for a stored-formula match
because it cannot verify the export step — only that the value
was stored unchanged. A 55% confidence finding is not a
confirmed vulnerability; it is a heuristic. Findings below the
70% threshold are dropped so that the report only contains
findings the scanner can actually stand behind.

In honest mode (the default) the heuristic is surfaced as an
``UNCERTAIN`` finding named ``DAST:CSV_INJECTION-SUSPECTED`` so it
can be reviewed manually. Conservative mode keeps the historical
behaviour of dropping it.
"""
from __future__ import annotations

import asyncio
from typing import List

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type
from shared.verdict_policy import is_honest

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf


# A finding below this confidence is a heuristic, not a
# confirmation. Every other check in the DAST scanner enforces
# the same floor.
_MIN_CONFIDENCE = 70


_CSV_FIELD_HINTS = (
    "name", "title", "label", "note", "comment",
    "description", "reason", "memo",
)


class CsvInjectionCheck(BaseCheck):
    name = "csv-injection"

    def __init__(self, config, confirmer):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        try:
            forms = await page.evaluate(
                """() => Array.from(document.querySelectorAll('form'))
                    .map(f => Array.from(f.querySelectorAll(
                        'input[type="text"], input:not([type]), textarea'
                    )).map(i => ({name: i.name || i.id || ''})))
                    .flat()"""
            )
        except Exception:
            return out

        targets = [
            f for f in forms
            if any(h in (f.get("name") or "").lower()
                   for h in _CSV_FIELD_HINTS)
        ]
        if not targets:
            return out

        payloads = build_payload_set("csv_injection", waf_name=detected_waf(self.config))

        for target in targets[:2]:
            field_name = target["name"]
            if not field_name:
                continue
            for payload in payloads[:2]:
                try:
                    await page.fill(
                        f'[name="{field_name}"]', payload,
                    )
                    try:
                        async with page.expect_navigation(
                            wait_until="domcontentloaded",
                            timeout=6000,
                        ):
                            await page.evaluate(
                                """(n) => {
                                    const el = document.querySelector(
                                        `[name="${n}"]`);
                                    if (el && el.form) el.form.submit();
                                }""",
                                field_name,
                            )
                    except Exception:
                        pass
                    body = await page.content()
                except Exception:
                    continue

                result = self.confirmer.confirm(
                    "csv_injection", payload, body, "", 0, 0,
                )
                if not result.confirmed:
                    continue

                # A stored formula proves the export-time escape is
                # missing only if we can observe the export, which we
                # cannot. Honest mode therefore reports it as an
                # UNCERTAIN finding for manual review instead of
                # silently performing the form submissions for nothing
                # and then dropping the result. Conservative mode keeps
                # the old behaviour of suppressing sub-70 heuristics.
                uncertain = result.confidence < _MIN_CONFIDENCE
                if uncertain and not is_honest():
                    continue

                poc = await capture_poc_if_enabled(
                    page, self.config, payload=payload,
                )
                vt = get_vuln_type("csv_injection")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id=(
                        "DAST:CSV_INJECTION-SUSPECTED" if uncertain
                        else "DAST:CSV_INJECTION-CONFIRMED"
                    ),
                    category=vt.label,
                    url=url,
                    field_name=field_name,
                    severity=vt.default_severity,
                    confidence="LOW" if uncertain else "MEDIUM",
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        result.evidence
                        + (" The value was stored unmodified, but the "
                           "CSV export step itself was not observed; "
                           "confirm by exporting and opening the file "
                           "in a spreadsheet application." if uncertain else "")
                    ),
                    evidence=(
                        f"Formula stored unmodified in "
                        f"'{field_name}'"
                    ),
                    evidence_type=EvidenceType.VISUAL.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="UNCERTAIN" if uncertain else "TRUE_POSITIVE",
                    affected_urls=[url],
                    poc_screenshot=poc,
                ))
                return out

        return out