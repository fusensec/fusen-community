"""Time-of-check/time-of-use race on one-time state changes.

Target-scoped: a race test replays a state-changing request eight
times, so it is bounded to a single endpoint per host.

Discovery prefers POST forms whose action suggests a normally-one-time
operation (coupon, redeem, transfer, like, vote, claim, order...). If
the current URL itself carries such a token plus an ``id``/``action``
parameter, it is used as a fallback action target. Only endpoints with
that one-time semantics are tested — replaying an arbitrary "update
profile" form would be both noisy and potentially destructive.

Eight identical POSTs are sent concurrently with ``asyncio.gather``.
More than one 200/302 response carrying a success marker (while the
endpoint is one-time by nature) indicates a missing atomic check and
is reported.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_ONE_TIME_TOKENS = (
    "coupon", "redeem", "voucher", "promo", "discount",
    "transfer", "withdraw", "payment", "checkout", "order",
    "like", "vote", "claim", "claimreward", "register",
    "enroll", "subscribe", "invite", "referral",
)
_SUCCESS_MARKERS = (
    "success", "succeeded", "applied", "redeemed", "confirmed",
    "processed", "completed", "thank you", "liked", "voted",
    "transferred", "order placed", "coupon applied", "registered",
)
_FAILURE_MARKERS = (
    "already used", "already redeemed", "expired", "invalid coupon",
    "limit reached", "not eligible", "insufficient", "failed",
)
_SUCCESS_STATUSES = (200, 201, 302)
_CONCURRENCY = 8
_TIMEOUT_MS = 8000


def _is_one_time(*chunks: str) -> bool:
    haystack = " ".join(c.lower() for c in chunks if c)
    return any(token in haystack for token in _ONE_TIME_TOKENS)


def _has_action_or_id_param(url: str) -> bool:
    params = parse_qsl(urlparse(url).query, keep_blank_values=True)
    return any(
        key.lower() in ("id", "action", "op", "op_type", "type")
        for key, _ in params
    )


def _success(status: int, body: str) -> bool:
    if status not in _SUCCESS_STATUSES:
        return False
    low = (body or "").lower()
    if any(marker in low for marker in _FAILURE_MARKERS):
        return False
    return any(marker in low for marker in _SUCCESS_MARKERS)


class RaceConditionCheck(BaseCheck):
    """Detects repeatable one-time state changes under concurrency."""

    name = "race-condition"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def _find_endpoint(
        self, page: Page, url: str,
    ) -> Optional[Dict[str, Any]]:
        try:
            forms = await page.evaluate(
                """() => {
                    const out = [];
                    for (const form of document.querySelectorAll('form')) {
                        const method = (
                            form.getAttribute('method') || 'GET'
                        ).toUpperCase();
                        if (method !== 'POST') continue;
                        const fields = {};
                        for (const el of form.querySelectorAll(
                            'input[name], textarea[name], select[name]'
                        )) {
                            if (el.type === 'password') continue;
                            fields[el.name] = el.value || '';
                        }
                        out.push({
                            action: form.getAttribute('action') || '',
                            fields,
                        });
                    }
                    return out;
                }"""
            )
        except Exception as e:
            logger.debug("race-condition: form enum failed: %s", e)
            forms = []

        for form in forms or []:
            action = urljoin(url, form.get("action") or url)
            if _is_one_time(action):
                return {
                    "action": action,
                    "fields": form.get("fields", {}),
                    "source": "POST form",
                }

        # Fallback: an API-style one-time URL with an id/action param.
        if _is_one_time(url) and _has_action_or_id_param(url):
            return {
                "action": url,
                "fields": dict(parse_qsl(
                    urlparse(url).query, keep_blank_values=True,
                )),
                "source": "query parameters",
            }
        return None

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if target_host in self._tested_hosts:
            return []
        self._tested_hosts.add(target_host)
        out: List[Finding] = []

        try:
            endpoint = await self._find_endpoint(page, url)
            if not endpoint:
                return []

            async def fire() -> Optional[Dict[str, Any]]:
                try:
                    resp = await context.request.post(
                        endpoint["action"],
                        data=endpoint["fields"],
                        timeout=_TIMEOUT_MS,
                        max_redirects=0,
                    )
                    body = await resp.text()
                    return {"status": resp.status, "body": body or ""}
                except Exception as e:
                    logger.debug(
                        "race-condition: POST to %s failed: %s",
                        endpoint["action"], e,
                    )
                    return None

            responses = await asyncio.gather(
                *[fire() for _ in range(_CONCURRENCY)],
                return_exceptions=True,
            )

            successes: List[Dict[str, Any]] = []
            statuses: List[str] = []
            for item in responses:
                if isinstance(item, BaseException):
                    logger.debug(
                        "race-condition: concurrent POST raised: %s", item,
                    )
                    continue
                if not item:
                    statuses.append("error")
                    continue
                statuses.append(str(item["status"]))
                if _success(item["status"], item["body"]):
                    successes.append(item)

            if len(successes) <= 1:
                return []

            vt = get_vuln_type("race_condition")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:RACE-CONDITION-REPEATED-STATE",
                category=vt.label,
                url=endpoint["action"],
                field_name=", ".join(endpoint["fields"].keys()) or None,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    "Race condition / repeated state change: "
                    f"{len(successes)} of {_CONCURRENCY} concurrent "
                    "identical POSTs to a normally one-time endpoint "
                    f"({endpoint['source']}) returned a success marker. "
                    "The missing atomic check allows a single-use action "
                    "to be applied more than once (e.g. double coupon "
                    "redemption, duplicate transfer, or vote stacking)."
                ),
                evidence=(
                    f"Endpoint: {endpoint['action']} "
                    f"(discovered via {endpoint['source']})\n"
                    f"Fields: {endpoint['fields']}\n"
                    f"Successful responses: {len(successes)}/"
                    f"{_CONCURRENCY}\n"
                    f"Statuses: [{', '.join(statuses)}]\n"
                    f"Success markers: {', '.join(_SUCCESS_MARKERS)}"
                ),
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url, endpoint["action"]],
                payload=str(endpoint["fields"]),
                occurrences=len(successes),
            ))
            return out
        except Exception as e:
            logger.debug("Race condition check failed for %s: %s", url, e)
            return out
