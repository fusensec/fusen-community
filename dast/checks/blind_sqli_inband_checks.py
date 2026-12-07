"""In-band blind SQL injection confirmation (boolean-based and time-based).

Distinct from :mod:`blind_sqli_checks`, which defers its verdict to an
out-of-band callback. Here the signal is visible in the *same* response:
either a body-shape change between two logically-opposite boolean
conditions, or a repeatable timing delay from a DBMS sleep primitive.

Confirmation discipline
-----------------------
  * Boolean: the ``' AND 1=1--`` and ``' AND 1=2--`` responses must
    differ by more than 100 bytes *and* by more than 10%. A small
    difference is treated as noise (dynamic CSRF tokens, timestamps).
  * Time: the injected response must be at least 4 seconds slower than
    the baseline, and a *second* identical attempt must show the same
    delta. A single slow response is treated as a transient stall.

Both tests share a hard 12-request budget. Every candidate param/field
is limited to at most two entries, and the first confirmed candidate
produces the single finding for this page.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import (
    parse_qsl,
    urlencode,
    urljoin,
    urlparse,
    urlunparse,
)

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_SQL_FIELD_HINTS = (
    "id", "_id", "uid", "user_id", "account_id", "order_id",
    "product_id", "item_id", "record_id", "customer_id",
    "uuid", "guid",
    "username", "user", "login", "email",
    "q", "query", "search", "filter", "where", "keyword",
    "term", "term_id",
    "sort", "order", "orderby", "order_by", "column", "field",
    "from", "to", "start", "end", "date_from", "date_to",
    "start_date", "end_date", "year", "month",
)

_MAX_CANDIDATES = 2
_MAX_REQUESTS = 12
_TIMEOUT_MS = 8000

_BOOL_TRUE = "' AND 1=1--"
_BOOL_FALSE = "' AND 1=2--"
_TIME_PAYLOADS = (
    "' AND SLEEP(5)--",
    "' AND WAITFOR DELAY '0:0:5'--",
    "' AND BENCHMARK(10000000,MD5(1))--",
)

_MIN_TIME_DELTA_MS = 4000
_MIN_BODY_DIFF_BYTES = 100
_MIN_BODY_DIFF_PCT = 0.10


def _is_sql_field(name: str) -> bool:
    if not name:
        return False
    lower = name.lower()
    for hint in _SQL_FIELD_HINTS:
        pattern = rf"(?<![a-zA-Z0-9]){re.escape(hint)}(?![a-zA-Z0-9])"
        if re.search(pattern, lower):
            return True
    return False


def _with_query_value(parsed, name: str, value: str) -> str:
    """Return ``url`` with ``name`` set to ``value`` in the query string."""
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    updated = []
    for key, original in pairs:
        if key == name and not replaced:
            updated.append((key, value))
            replaced = True
        else:
            updated.append((key, original))
    if not replaced:
        updated.append((name, value))
    return urlunparse((
        parsed.scheme, parsed.netloc, parsed.path, "",
        urlencode(updated), "",
    ))


class BlindSqliInbandCheck(BaseCheck):
    """Confirms blind SQLi from in-band boolean/timing signals."""

    name = "blind-sqli-inband"

    def __init__(self, config) -> None:
        super().__init__(config)
        self.budget = {"n": 0}

    async def _probe(
        self, context: BrowserContext, target: Dict[str, Any],
        value: str,
    ) -> Optional[Dict[str, Any]]:
        """Send one bounded request with ``value`` substituted, measure it."""
        if self.budget["n"] >= _MAX_REQUESTS:
            return None
        self.budget["n"] += 1
        t0 = time.monotonic()
        try:
            if target["kind"] == "query":
                request_url = _with_query_value(
                    target["parsed"], target["name"], value,
                )
                resp = await context.request.get(
                    request_url, timeout=_TIMEOUT_MS, max_redirects=0,
                )
            else:
                data = dict(target["fields"])
                data[target["name"]] = value
                resp = await context.request.post(
                    target["action"], data=data,
                    timeout=_TIMEOUT_MS, max_redirects=0,
                )
            body = await resp.text()
            status = resp.status
        except Exception as e:
            logger.debug("blind-sqli-inband: request failed: %s", e)
            return None
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        body = body or ""
        return {
            "status": status,
            "body": body,
            "len": len(body),
            "hash": hashlib.sha256(
                body.encode("utf-8", "replace"),
            ).hexdigest()[:16],
            "ms": elapsed_ms,
        }

    async def _candidates(
        self, page: Page, url: str,
    ) -> List[Dict[str, Any]]:
        parsed = urlparse(url)
        targets: List[Dict[str, Any]] = []
        seen: set = set()

        for name, value in parse_qsl(parsed.query, keep_blank_values=True):
            if not _is_sql_field(name) or name in seen:
                continue
            seen.add(name)
            targets.append({
                "kind": "query",
                "name": name,
                "base_value": value,
                "parsed": parsed,
            })

        try:
            form_fields = await page.evaluate(
                """() => {
                    const out = [];
                    for (const form of document.querySelectorAll('form')) {
                        const action = form.getAttribute('action') || '';
                        const fields = {};
                        for (const el of form.querySelectorAll(
                            'input[name], textarea[name], select[name]'
                        )) {
                            fields[el.name] = el.value || '';
                        }
                        for (const name of Object.keys(fields)) {
                            out.push({ name, action, fields });
                        }
                    }
                    return out;
                }"""
            )
        except Exception as e:
            logger.debug("blind-sqli-inband: form enum failed: %s", e)
            form_fields = []

        for entry in form_fields or []:
            name = entry.get("name") or ""
            if not _is_sql_field(name) or name in seen:
                continue
            seen.add(name)
            action = urljoin(url, entry.get("action") or url)
            targets.append({
                "kind": "form",
                "name": name,
                "base_value": entry.get("fields", {}).get(name, ""),
                "action": action,
                "fields": entry.get("fields", {}),
            })

        return targets[:_MAX_CANDIDATES]

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        self.budget["n"] = 0
        try:
            targets = await self._candidates(page, url)
            if not targets:
                return []
            vt = get_vuln_type("blind_sqli_inband")

            for target in targets:
                if self.budget["n"] >= _MAX_REQUESTS:
                    break

                baseline = await self._probe(
                    context, target, target["base_value"],
                )
                if not baseline:
                    continue

                evidence_lines = [
                    f"Injection point: {target['name']} "
                    f"({target['kind']})",
                    f"Baseline: status={baseline['status']}, "
                    f"body={baseline['len']} bytes, "
                    f"elapsed={baseline['ms']} ms",
                ]
                confirmed_payload = None
                confirmed_kind = None
                payload_ms = None
                baseline_ms = None

                # --- Boolean-based -----------------------------------
                true_res = await self._probe(context, target, _BOOL_TRUE)
                false_res = await self._probe(context, target, _BOOL_FALSE)
                if true_res and false_res:
                    diff = abs(true_res["len"] - false_res["len"])
                    pct = diff / max(
                        true_res["len"], false_res["len"], 1,
                    )
                    if (
                        diff > _MIN_BODY_DIFF_BYTES
                        and pct > _MIN_BODY_DIFF_PCT
                    ):
                        confirmed_payload = _BOOL_TRUE
                        confirmed_kind = "boolean"
                        evidence_lines.extend([
                            "Boolean-based:",
                            f"  '{_BOOL_TRUE}' -> status="
                            f"{true_res['status']}, "
                            f"body={true_res['len']} bytes, "
                            f"sha256[:16]={true_res['hash']}",
                            f"  '{_BOOL_FALSE}' -> status="
                            f"{false_res['status']}, "
                            f"body={false_res['len']} bytes, "
                            f"sha256[:16]={false_res['hash']}",
                            f"  body diff={diff} bytes "
                            f"({pct * 100:.1f}%)",
                        ])

                # --- Time-based --------------------------------------
                for time_payload in _TIME_PAYLOADS:
                    if self.budget["n"] >= _MAX_REQUESTS:
                        break
                    first = await self._probe(context, target, time_payload)
                    if not first:
                        continue
                    first_delta = first["ms"] - baseline["ms"]
                    if first_delta < _MIN_TIME_DELTA_MS:
                        continue
                    second = await self._probe(context, target, time_payload)
                    if not second:
                        continue
                    second_delta = second["ms"] - baseline["ms"]
                    if second_delta >= _MIN_TIME_DELTA_MS:
                        confirmed_payload = time_payload
                        confirmed_kind = "time"
                        payload_ms = first["ms"]
                        baseline_ms = baseline["ms"]
                        evidence_lines.extend([
                            "Time-based (repeatable):",
                            f"  payload={time_payload}",
                            f"  baseline={baseline['ms']} ms, "
                            f"attempt1={first['ms']} ms "
                            f"(+{first_delta} ms), "
                            f"attempt2={second['ms']} ms "
                            f"(+{second_delta} ms)",
                        ])
                        break

                if not confirmed_payload:
                    continue

                return [Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:BLIND_SQLI-INBAND-CONFIRMED",
                    category=vt.label,
                    url=url,
                    field_name=target["name"],
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        "Blind SQL Injection (in-band) confirmed via "
                        f"{confirmed_kind}-based testing on "
                        f"'{target['name']}': the application's response "
                        "changed according to an injected SQL condition "
                        "in a way that cannot be explained by normal "
                        "page variance."
                    ),
                    evidence="\n".join(evidence_lines),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    payload=confirmed_payload,
                    timing_baseline_ms=baseline_ms,
                    timing_payload_ms=payload_ms,
                )]

            return []
        except Exception as e:
            logger.debug(
                "Blind SQLi in-band check failed for %s: %s", url, e,
            )
            return []
