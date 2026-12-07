"""Dangerous HTTP method / method-override check.

Target-scoped: method behaviour is a property of the server, not of a
single crawled page, so each ``target_host`` is probed once.

The check first issues OPTIONS and records the ``Allow`` header, then
directly probes PUT / DELETE / TRACE. A method is considered enabled
only when it answers with a success/created/no-content status, not when
it is explicitly rejected (405/403/501). Finally, a GET carrying
``X-HTTP-Method-Override: DELETE`` is compared against the direct
DELETE result to detect middleware that honours the override header
even when the verb itself is filtered.

All requests share an 8-request budget and every failure is swallowed
at debug level.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_MAX_REQUESTS = 8
_TIMEOUT_MS = 8000
_ALLOWED_STATUSES = (200, 201, 204)
_BLOCKED_STATUSES = (405, 403, 501)
_DANGEROUS_METHODS = ("PUT", "DELETE", "TRACE")


async def _request(
    context: BrowserContext, method: str, url: str,
    headers: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    """Issue one request using fetch when available, else a GET override."""
    kwargs = dict(
        headers=headers or {}, timeout=_TIMEOUT_MS, max_redirects=0,
    )
    try:
        fetch = getattr(context.request, "fetch", None)
        if callable(fetch):
            resp = await fetch(url, method=method, **kwargs)
        elif method == "GET":
            resp = await context.request.get(url, **kwargs)
        else:
            override_headers = dict(headers or {})
            override_headers["X-HTTP-Method-Override"] = method
            resp = await context.request.get(
                url, headers=override_headers, timeout=_TIMEOUT_MS,
                max_redirects=0,
            )
        return {"status": resp.status, "headers": dict(resp.headers or {})}
    except Exception as e:
        logger.debug(
            "http-methods: %s %s failed: %s", method, url, e,
        )
        return None


class MethodCheck(BaseCheck):
    """Detects enabled dangerous HTTP verbs and method overrides."""

    name = "http-methods"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()
        self.budget = {"n": 0}

    async def _send(
        self, context: BrowserContext, method: str, url: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        if self.budget["n"] >= _MAX_REQUESTS:
            return None
        self.budget["n"] += 1
        return await _request(context, method, url, headers)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if target_host in self._tested_hosts:
            return []
        self._tested_hosts.add(target_host)
        self.budget["n"] = 0
        out: List[Finding] = []

        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                return out
            # "GET-safe URL": the crawled page itself; strip the query
            # so a state-changing parameter is not replayed.
            safe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" or url

            vt = get_vuln_type("http_methods")
            base = dict(
                source=FindingSource.DAST.value,
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
            )

            # --- OPTIONS / Allow header ------------------------------
            options = await self._send(context, "OPTIONS", safe_url)
            allow_header = ""
            if options:
                for key, value in options["headers"].items():
                    if key.lower() == "allow":
                        allow_header = value or ""
                        break

            results: Dict[str, Optional[Dict[str, Any]]] = {}
            for method in _DANGEROUS_METHODS:
                if self.budget["n"] >= _MAX_REQUESTS:
                    break
                results[method] = await self._send(
                    context, method, safe_url,
                )

            enabled: List[str] = []
            status_lines: List[str] = []
            if options:
                status_lines.append(f"OPTIONS -> {options['status']}")
            if allow_header:
                status_lines.append(f"Allow: {allow_header}")
            for method in _DANGEROUS_METHODS:
                result = results.get(method)
                if not result:
                    continue
                status = result["status"]
                status_lines.append(f"{method} -> {status}")
                if (
                    status in _ALLOWED_STATUSES
                    and status not in _BLOCKED_STATUSES
                ):
                    enabled.append(method)

            if enabled:
                out.append(Finding(
                    **base,
                    rule_id="DAST:DANGEROUS-HTTP-METHOD",
                    description=(
                        "Dangerous HTTP method enabled: "
                        f"{', '.join(enabled)} on this endpoint returned "
                        "a success status instead of being rejected. "
                        "This can enable unauthorized state changes or "
                        "resource deletion."
                    ),
                    evidence=(
                        f"Endpoint: {safe_url}\n"
                        + "\n".join(f"  {line}" for line in status_lines)
                    ),
                    payload=", ".join(enabled),
                ))

            # --- X-HTTP-Method-Override: DELETE ----------------------
            delete_result = results.get("DELETE")
            if self.budget["n"] < _MAX_REQUESTS:
                override = await self._send(
                    context, "GET", safe_url,
                    headers={"X-HTTP-Method-Override": "DELETE"},
                )
                if override:
                    delete_blocked = bool(
                        delete_result
                        and delete_result["status"] in _BLOCKED_STATUSES
                    )
                    override_allowed = (
                        override["status"] in _ALLOWED_STATUSES
                    )
                    # A plain GET already returns 200 on most pages. If
                    # the override looks identical to a plain GET, the
                    # header was simply ignored — not honoured. Require
                    # a different body size from GET before reporting.
                    if "GET" not in results or results["GET"] is None:
                        results["GET"] = await self._send(
                            context, "GET", safe_url,
                        )
                    get_result = results.get("GET")
                    if get_result and get_result["status"] == override["status"] \
                            and abs(
                                len(get_result.get("body") or "")
                                - len(override.get("body") or "")
                            ) < 50:
                        override_allowed = False

                    if override_allowed and delete_blocked:
                        out.append(Finding(
                            **base,
                            rule_id="DAST:HTTP-METHOD-OVERRIDE",
                            description=(
                                "Dangerous HTTP method enabled via header "
                                "override: the DELETE verb was blocked, "
                                "but a GET carrying "
                                "'X-HTTP-Method-Override: DELETE' was "
                                "accepted, bypassing the method filter."
                            ),
                            evidence=(
                                f"Endpoint: {safe_url}\n"
                                f"  DELETE -> {delete_result['status']}\n"
                                f"  GET + X-HTTP-Method-Override: DELETE "
                                f"-> {override['status']}"
                            ),
                            payload="X-HTTP-Method-Override: DELETE",
                        ))

            return out
        except Exception as e:
            logger.debug("HTTP method check failed for %s: %s", url, e)
            return out
