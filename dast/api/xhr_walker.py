"""Replay captured XHR/fetch requests with injected payloads.

Three injection modes:

  * **Query parameters** — extracted from the captured URL, tested
    for SQLi / XSS / SSRF / RCE / etc. based on field name.
  * **JSON body fields** — extracted from the captured JSON, tested
    the same way.
  * **Form-urlencoded body fields** — same.

XML bodies are not treated as form-encoded; they are skipped by the
field injector because an XML document would parse as a bogus form
field name.

WAF-aware payloads
------------------
When a WAF is detected (``config.waf_evasion.detected_waf``), the
``_payloads`` helper threads the name into ``build_payload_set``
so SQLi / XSS get per-WAF tampered variants. On a target with no
WAF the payload set is unchanged.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import (
    parse_qsl, urlencode, urlparse, urlunparse,
)

from playwright.async_api import BrowserContext

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.confirmer import ConfirmationResult, FindingConfirmer
from dast.injectors.field_classifier import FieldSignal, classify_field
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type
from dast.injectors.waf_context import detected_waf

from shared.verdict_policy import severity_for

logger = logging.getLogger(__name__)


_MAX_PAYLOADS_PER_FIELD = 8
_MAX_VULN_TYPES_PER_FIELD = 3
_MIN_CONFIDENCE = 70

_REQUEST_TIMEOUT_MS = 15000


_SKIP_HEADERS = frozenset({
    "content-length", "host", "connection",
    "transfer-encoding", "upgrade", "keep-alive",
    "proxy-authenticate", "proxy-authorization", "te", "trailer",
})


def _fallback_candidates() -> list[FieldSignal]:
    return [
        FieldSignal("sqli", 55, "unclassified XHR field (fallback)"),
        FieldSignal("ssti", 45, "unclassified XHR field (fallback)"),
        FieldSignal("rce", 45, "unclassified XHR field (fallback)"),
    ]


def _looks_like_json(body: str) -> bool:
    if not body:
        return False
    s = body.lstrip()
    return s.startswith("{") or s.startswith("[")


def _looks_like_form(body: str) -> bool:
    """True only for genuine form-urlencoded bodies.

    XML and HTML are explicitly excluded. ``<?xml version="1.0"?>``
    contains ``=`` and no ``{``, so a naive ``"=" in body and "{"``
    not in body`` check would match it. Treating an XML body as
    form-encoded produces a single field named ``<?xml version``
    and fires SSRF/SQLi payloads at a field that does not exist on
    the target. On a real XML API the form-encoded body is
    rejected before reaching the XML parser, so those findings
    would be false positives.

    Rejecting any body that starts with ``<`` (after leading
    whitespace) is a strong, cheap guard — real form-urlencoded
    bodies never start with ``<``.
    """
    if not body:
        return False
    s = body.lstrip()
    if s.startswith("<"):
        return False
    return "=" in body and "{" not in body


def _looks_like_xml(body: str) -> bool:
    if not body:
        return False
    s = body.lstrip().lower()
    if s.startswith("<?xml"):
        return True
    if s.startswith("<") and "</" in s:
        return True
    return False


def _rebuild_query(parsed, param_name: str, value: str) -> str:
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    new_pairs = [
        (k, value if k == param_name else v) for k, v in pairs
    ]
    return urlunparse((
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, urlencode(new_pairs), parsed.fragment,
    ))


def _header_lc(headers: dict, name: str) -> str:
    """Case-insensitive header lookup."""
    target = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == target:
            return str(v or "")
    return ""


class XHRWalker:
    """Replay captured XHRs with injected payloads."""

    def __init__(
        self,
        xhrs,
        config,
        confirmer: FindingConfirmer,
    ) -> None:
        self.xhrs = xhrs
        self.config = config
        self.confirmer = confirmer
        self._tested = 0
        self._last_content_type: str = ""

    async def run(self, context: BrowserContext) -> list[Finding]:
        findings: list[Finding] = []
        for xhr in self.xhrs:
            try:
                findings.extend(await self._scan_xhr(context, xhr))
            except Exception as e:
                logger.debug(
                    "XHR %s %s failed: %s",
                    xhr.get("method"), xhr.get("url"), e,
                )
        logger.info(
            "XHR walker complete: %d endpoints tested, %d findings",
            self._tested, len(findings),
        )
        return findings

    async def _scan_xhr(
        self, context: BrowserContext, xhr: dict,
    ) -> list[Finding]:
        self._tested += 1
        method = (xhr.get("method") or "GET").upper()
        url = xhr.get("url") or ""
        body = xhr.get("body")
        headers = xhr.get("headers") or {}

        baseline = await self._send(context, method, url, body, headers)
        if baseline is None:
            return []
        base_text, base_status, base_elapsed = baseline
        if base_status >= 500:
            return []

        # JSON endpoints are tested in-band (query/JSON/form fields).
        # XML bodies are not form-encoded and are skipped by the injector.
        out: list[Finding] = []

        is_xml_body = bool(body and _looks_like_xml(body))
        is_form_body = bool(body and _looks_like_form(body))
        is_json_body = bool(body and _looks_like_json(body))

        if not is_xml_body:
            logger.debug(
                "XHR testing %s %s (body=%s, keys=%s)",
                method, url,
                "json" if is_json_body else (
                    "form" if is_form_body else (
                        "none" if not body else "other"
                    )
                ),
                self._body_keys(body),
            )

            parsed = urlparse(url)
            if parsed.query:
                for param_name, _ in parse_qsl(
                    parsed.query, keep_blank_values=True,
                ):
                    hit = await self._test_query_param(
                        context, method, url, body, headers,
                        param_name, base_text, base_elapsed,
                    )
                    if hit is not None:
                        out.append(hit)
                        break

            if is_json_body:
                try:
                    data = json.loads(body)
                except Exception:
                    data = None
                if isinstance(data, dict):
                    for field_name in data.keys():
                        hit = await self._test_json_field(
                            context, method, url, data, headers,
                            field_name, base_text, base_elapsed,
                        )
                        if hit is not None:
                            out.append(hit)
                            break

            elif is_form_body:
                pairs = parse_qsl(body, keep_blank_values=True)
                for field_name, _ in pairs:
                    hit = await self._test_form_field(
                        context, method, url, pairs, headers,
                        field_name, base_text, base_elapsed,
                    )
                    if hit is not None:
                        out.append(hit)
                        break

        return out

    # In-band tests
    # ================================================================
    async def _test_query_param(
        self, context, method, url, body, headers,
        param_name, base_text, base_elapsed,
    ) -> Optional[Finding]:
        candidates = classify_field(param_name, "text") or \
                     _fallback_candidates()
        parsed = urlparse(url)

        for sig in candidates[:_MAX_VULN_TYPES_PER_FIELD]:
            for payload in self._payloads(sig.vuln_type):
                test_url = _rebuild_query(parsed, param_name, payload)
                t0 = time.time()
                resp = await self._send(
                    context, method, test_url, body, headers,
                )
                if resp is None:
                    continue
                text, _status, _elapsed = resp
                elapsed = int((time.time() - t0) * 1000)
                result = self.confirmer.confirm(
                    sig.vuln_type, payload, text, base_text,
                    elapsed, base_elapsed,
                )
                if result.confirmed and result.confidence >= _MIN_CONFIDENCE:
                    return self._build_finding(
                        method, url, param_name, "query",
                        sig.vuln_type, payload, result,
                    )
        return None

    async def _test_json_field(
        self, context, method, url, data, headers,
        field_name, base_text, base_elapsed,
    ) -> Optional[Finding]:
        candidates = classify_field(field_name, "text") or \
                     _fallback_candidates()

        for sig in candidates[:_MAX_VULN_TYPES_PER_FIELD]:
            for payload in self._payloads(sig.vuln_type):
                test_body = dict(data)
                test_body[field_name] = payload
                body_str = json.dumps(test_body)
                t0 = time.time()
                resp = await self._send(
                    context, method, url, body_str, headers,
                )
                if resp is None:
                    continue
                text, _status, _elapsed = resp
                elapsed = int((time.time() - t0) * 1000)
                result = self.confirmer.confirm(
                    sig.vuln_type, payload, text, base_text,
                    elapsed, base_elapsed,
                )
                if result.confirmed and result.confidence >= _MIN_CONFIDENCE:
                    return self._build_finding(
                        method, url, field_name, "body",
                        sig.vuln_type, payload, result,
                    )
        return None

    async def _test_form_field(
        self, context, method, url, pairs, headers,
        field_name, base_text, base_elapsed,
    ) -> Optional[Finding]:
        candidates = classify_field(field_name, "text") or \
                     _fallback_candidates()

        for sig in candidates[:_MAX_VULN_TYPES_PER_FIELD]:
            for payload in self._payloads(sig.vuln_type):
                new_pairs = [
                    (k, payload if k == field_name else v)
                    for k, v in pairs
                ]
                body_str = urlencode(new_pairs)
                t0 = time.time()
                resp = await self._send(
                    context, method, url, body_str, headers,
                )
                if resp is None:
                    continue
                text, _status, _elapsed = resp
                elapsed = int((time.time() - t0) * 1000)
                result = self.confirmer.confirm(
                    sig.vuln_type, payload, text, base_text,
                    elapsed, base_elapsed,
                )
                if result.confirmed and result.confidence >= _MIN_CONFIDENCE:
                    return self._build_finding(
                        method, url, field_name, "form",
                        sig.vuln_type, payload, result,
                    )
        return None

    def _payloads(self, vtype: str) -> list[str]:
        waf = self.config.waf_evasion
        # Respect the scanner-wide cap so XHR replay tries the same
        # number of payloads per field as the DOM injector, instead
        # of silently truncating to the module default of 8. On a
        # WAF'd target this is the difference between "8 classic
        # payloads that get blocked" and "8 WAF-specific bypasses
        # that go through".
        cap = int(getattr(
            self.config, "max_payloads_per_input",
            _MAX_PAYLOADS_PER_FIELD,
        ))
        return build_payload_set(
            vuln_type=vtype,
            waf_level=waf.level,
            include_latest=True,
            include_evasion=waf.enabled,
            max_evasion=waf.max_evasion_payloads_per_input,
            waf_name=detected_waf(self.config),
        )[:cap]
        
    @staticmethod
    async def _dispatch(
        context: BrowserContext, method: str, url: str,
        kwargs: dict,
    ):
        method = method.upper()
        if method == "GET":
            return await context.request.get(url, **kwargs)
        if method == "POST":
            return await context.request.post(url, **kwargs)
        if method == "PUT":
            return await context.request.put(url, **kwargs)
        if method == "PATCH":
            return await context.request.patch(url, **kwargs)
        if method == "DELETE":
            return await context.request.delete(url, **kwargs)
        return await context.request.fetch(
            url, method=method, **kwargs,
        )

    async def _send(
        self, context, method, url, body, headers,
    ) -> Optional[tuple[str, int, int]]:
        try:
            t0 = time.time()

            send_headers: dict[str, str] = {}
            for k, v in (headers or {}).items():
                if k.lower() in _SKIP_HEADERS:
                    continue
                send_headers[k] = str(v)

            kwargs: dict[str, Any] = {
                "timeout": _REQUEST_TIMEOUT_MS,
                "max_redirects": 3,
            }

            if body:
                kwargs["data"] = body.encode("utf-8")
                has_ct = any(
                    k.lower() == "content-type"
                    for k in send_headers
                )
                if not has_ct:
                    if _looks_like_json(body):
                        send_headers["Content-Type"] = (
                            "application/json"
                        )
                    elif _looks_like_xml(body):
                        send_headers["Content-Type"] = (
                            "application/xml"
                        )
                    else:
                        send_headers["Content-Type"] = (
                            "application/x-www-form-urlencoded"
                        )

            if send_headers:
                kwargs["headers"] = send_headers

            try:
                resp = await self._dispatch(
                    context, method, url, kwargs,
                )
            except Exception as first:
                if "ECONNRESET" in str(first):
                    logger.debug(
                        "XHR %s %s ECONNRESET — retrying once",
                        method, url,
                    )
                    resp = await self._dispatch(
                        context, method, url, kwargs,
                    )
                else:
                    raise

            text = await resp.text()
            try:
                self._last_content_type = (
                    resp.headers.get("content-type", "") or ""
                )
            except Exception:
                self._last_content_type = ""
            return text, resp.status, int((time.time() - t0) * 1000)
        except Exception as e:
            logger.debug(
                "XHR request %s %s failed: %s", method, url, e,
            )
            return None

    @staticmethod
    def _body_keys(body: Optional[str]) -> list[str]:
        if not body:
            return []
        if _looks_like_json(body):
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    return list(data.keys())
            except Exception:
                pass
        if _looks_like_form(body):
            return [
                k for k, _ in parse_qsl(body, keep_blank_values=True)
            ]
        return []

    def _build_finding(
        self, method, url, field_name, location,
        vtype, payload, result,
    ) -> Finding:
        vt = get_vuln_type(vtype)
        # Honest mode preserves the declared severity; confidence describes
        # the evidence, not the risk. Any capping is policy-driven only.
        severity = severity_for(
            vt.default_severity,
            evidence_type=result.evidence_type,
            confidence_score=result.confidence,
            settings=self.config,
        )
        return Finding(
            source=FindingSource.DAST.value,
            rule_id=f"DAST:XHR:{vtype.upper()}-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=field_name,
            severity=severity,
            confidence="HIGH" if result.confidence >= 85 else "MEDIUM",
            confidence_score=result.confidence,
            cwe=[vt.cwe],
            owasp=[vt.owasp],
            description=result.evidence,
            evidence=(
                f"{method} {url} — {location} field '{field_name}'"
            ),
            evidence_type=result.evidence_type,
            payload=payload,
            mitigation=vt.default_mitigation,
            verdict="TRUE_POSITIVE",
            affected_urls=[url],
        )