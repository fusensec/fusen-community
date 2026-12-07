"""Replay captured XHR/fetch requests with injected payloads.

Three injection modes:

  * **Query parameters** — extracted from the captured URL, tested
    for SQLi / XSS / SSRF / RCE / etc. based on field name.
  * **JSON body fields** — extracted from the captured JSON, tested
    the same way.
  * **Form-urlencoded body fields** — same.

XML bodies are NOT treated as form-encoded. The check
``_looks_like_form`` returns False for any body that starts with
``<``, and the XML body is instead handled by the blind XXE path
which replaces the entire body with an XXE payload. Without this
guard, an XML body ``<?xml version="1.0"?>...`` would parse as a
single form field named ``<?xml version`` and SSRF/SQLi payloads
would be injected into a field that does not exist on the
target. On a real XML API the form-encoded body is rejected
before reaching the XML parser, so those "findings" are false
positives; only a test server that scans the raw body for OOB
URLs would mask the bug.

For blind SQLi, the payload is fired in every cookie on the
request. Cookies named ``TrackingId``, ``session``, ``cart``, and
similar custom names do not match the ``_is_sql_field``
word-boundary check and were previously skipped entirely.

OOB dispatch
------------
When ``config.oob.enabled`` is True, the walker fires blind
payloads for SSRF, SQLi, RCE, and XXE. Each payload is
registered with the correlator before it is sent, and the
resulting finding is ``pending`` until the OOB poller resolves
it.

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
from dast.oob.payloads import all_payloads_for_class, supports_oob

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


_OOB_CLASSES_FOR_XHR = frozenset({
    "blind_ssrf",
    "blind_sqli",
    "blind_rce",
    "log4shell",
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


def _extract_oob_domain(correlator) -> str:
    if correlator is None:
        return ""
    try:
        host = correlator.client.oob_host("PLACEHOLDER")
        parts = host.split(".")
        if len(parts) >= 2:
            return ".".join(parts[1:])
    except Exception:
        pass
    return ""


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
        oob_correlator=None,
    ) -> None:
        self.xhrs = xhrs
        self.config = config
        self.confirmer = confirmer
        self.oob_correlator = oob_correlator
        self._tested = 0
        self._last_content_type: str = ""

    def _oob_enabled(self) -> bool:
        if self.oob_correlator is None:
            return False
        oob_cfg = getattr(self.config, "oob", None)
        return oob_cfg is not None and bool(oob_cfg.enabled)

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

        # JSON endpoints are tested in-band too (query/JSON/form fields);
        # only XML bodies are delegated to the OOB blind-XXE path below.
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

        if self._oob_enabled():
            if is_xml_body:
                out.extend(await self._test_blind_xxe_xhr(
                    context, method, url, body, headers,
                ))

            if not is_xml_body:
                out.extend(await self._test_xhr_oob(
                    context, method, url, body, headers,
                    base_text, base_elapsed,
                ))

        return out

    # ================================================================
    # Blind XXE for XML-bodied XHRs
    # ================================================================
    async def _test_blind_xxe_xhr(
        self, context, method, url, body, headers,
    ) -> list[Finding]:
        if not url:
            return []

        vt = get_vuln_type("blind_xxe")
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"
        oob_domain = _extract_oob_domain(self.oob_correlator)
        if not oob_domain:
            return []

        finding = Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:BLIND_XXE-CONFIRMED",
            category=vt.label,
            url=url,
            field_name="body",
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe], owasp=[vt.owasp],
            description=(
                "XXE payload submitted as XML body via XHR replay. "
                "Awaiting out-of-band callback."
            ),
            evidence=(
                f"{method} {url} — captured "
                f"Content-Type: {_header_lc(headers, 'content-type') or 'inferred-xml'}"
            ),
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )
        correlation_id = self.oob_correlator.register_injection(
            finding, scan_id, vuln_class="blind_xxe",
        )
        payloads = all_payloads_for_class(
            "blind_xxe", correlation_id, oob_domain,
        )
        if not payloads:
            return []
        payload = payloads[0]

        send_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            if k.lower() in _SKIP_HEADERS:
                continue
            send_headers[k] = str(v)
        original_ct = _header_lc(headers, "content-type")
        send_headers["Content-Type"] = (
            original_ct if "xml" in original_ct.lower()
            else "application/xml"
        )

        try:
            resp = await context.request.fetch(
                url,
                method=method,
                data=payload.encode("utf-8"),
                headers=send_headers,
                timeout=_REQUEST_TIMEOUT_MS,
                max_redirects=0,
            )
            logger.info(
                "Blind XXE (XHR): %s %s -> HTTP %d",
                method, url, resp.status,
            )
        except Exception as e:
            logger.warning(
                "Blind XXE (XHR): %s %s failed: %s",
                method, url, e,
            )
            return []

        finding.payload = payload
        finding.evidence = (
            f"{method} {url} — captured XML body\n"
            f"Payload: {payload[:200]}"
        )
        return [finding]

    # ================================================================
    # Blind SSRF / SQLi / RCE / Log4Shell
    # ================================================================
    async def _test_xhr_oob(
        self, context, method, url, body, headers,
        base_text, base_elapsed,
    ) -> list[Finding]:
        oob_domain = _extract_oob_domain(self.oob_correlator)
        if not oob_domain:
            return []

        scan_id = getattr(self.config, "_scan_id", "") or "unknown"
        out: list[Finding] = []

        parsed = urlparse(url)
        query_params = [
            name for name, _ in parse_qsl(
                parsed.query, keep_blank_values=True,
            )
        ]

        for param_name in query_params[:2]:
            candidates = classify_field(param_name, "text") or \
                         _fallback_candidates()
            oob_classes = [
                c.vuln_type for c in candidates
                if c.vuln_type in _OOB_CLASSES_FOR_XHR
            ]
            if not oob_classes:
                oob_classes = ["blind_ssrf", "blind_sqli"]

            for vtype in oob_classes[:2]:
                if not supports_oob(vtype):
                    continue
                vt = get_vuln_type(vtype)
                finding = self._oob_finding_for(
                    method, url, param_name, "query", vt, vtype,
                )
                correlation_id = (
                    self.oob_correlator.register_injection(
                        finding, scan_id, vuln_class=vtype,
                    )
                )
                payloads = all_payloads_for_class(
                    vtype, correlation_id, oob_domain,
                )
                if not payloads:
                    continue
                payload = payloads[0]
                test_url = _rebuild_query(parsed, param_name, payload)
                try:
                    await self._send(
                        context, method, test_url, body, headers,
                    )
                except Exception:
                    continue
                finding.payload = payload
                finding.evidence = (
                    f"{method} {url} — query param "
                    f"'{param_name}' — OOB class {vtype}"
                )
                out.append(finding)
                logger.info(
                    "OOB: submitted %s to XHR query param %s",
                    vtype, param_name,
                )

        if body and _looks_like_json(body):
            try:
                data = json.loads(body)
            except Exception:
                data = None
            if isinstance(data, dict):
                for field_name in list(data.keys())[:2]:
                    candidates = classify_field(
                        field_name, "text",
                    ) or _fallback_candidates()
                    oob_classes = [
                        c.vuln_type for c in candidates
                        if c.vuln_type in _OOB_CLASSES_FOR_XHR
                    ]
                    if not oob_classes:
                        oob_classes = ["blind_ssrf", "blind_sqli"]

                    for vtype in oob_classes[:2]:
                        if not supports_oob(vtype):
                            continue
                        vt = get_vuln_type(vtype)
                        finding = self._oob_finding_for(
                            method, url, field_name, "body",
                            vt, vtype,
                        )
                        correlation_id = (
                            self.oob_correlator.register_injection(
                                finding, scan_id, vuln_class=vtype,
                            )
                        )
                        payloads = all_payloads_for_class(
                            vtype, correlation_id, oob_domain,
                        )
                        if not payloads:
                            continue
                        payload = payloads[0]
                        test_body = dict(data)
                        test_body[field_name] = payload
                        body_str = json.dumps(test_body)
                        try:
                            await self._send(
                                context, method, url, body_str,
                                headers,
                            )
                        except Exception:
                            continue
                        finding.payload = payload
                        finding.evidence = (
                            f"{method} {url} — body field "
                            f"'{field_name}' — OOB class {vtype}"
                        )
                        out.append(finding)
                        logger.info(
                            "OOB: submitted %s to XHR JSON field %s",
                            vtype, field_name,
                        )

        elif body and _looks_like_form(body):
            pairs = parse_qsl(body, keep_blank_values=True)
            for field_name, _ in pairs[:2]:
                candidates = classify_field(
                    field_name, "text",
                ) or _fallback_candidates()
                oob_classes = [
                    c.vuln_type for c in candidates
                    if c.vuln_type in _OOB_CLASSES_FOR_XHR
                ]
                if not oob_classes:
                    oob_classes = ["blind_ssrf", "blind_sqli"]

                for vtype in oob_classes[:2]:
                    if not supports_oob(vtype):
                        continue
                    vt = get_vuln_type(vtype)
                    finding = self._oob_finding_for(
                        method, url, field_name, "form", vt, vtype,
                    )
                    correlation_id = (
                        self.oob_correlator.register_injection(
                            finding, scan_id, vuln_class=vtype,
                        )
                    )
                    payloads = all_payloads_for_class(
                        vtype, correlation_id, oob_domain,
                    )
                    if not payloads:
                        continue
                    payload = payloads[0]
                    new_pairs = [
                        (k, payload if k == field_name else v)
                        for k, v in pairs
                    ]
                    body_str = urlencode(new_pairs)
                    try:
                        await self._send(
                            context, method, url, body_str, headers,
                        )
                    except Exception:
                        continue
                    finding.payload = payload
                    finding.evidence = (
                        f"{method} {url} — form field "
                        f"'{field_name}' — OOB class {vtype}"
                    )
                    out.append(finding)
                    logger.info(
                        "OOB: submitted %s to XHR form field %s",
                        vtype, field_name,
                    )

        if self._oob_enabled():
            out.extend(await self._test_cookies_oob(
                context, method, url, body, headers,
            ))

        return out

    # ================================================================
    # Blind SQLi via cookies
    # ================================================================
    async def _test_cookies_oob(
        self, context, method, url, body, headers,
    ) -> list[Finding]:
        cookie_hdr = _header_lc(headers, "cookie")
        if not cookie_hdr:
            return []

        cookies: list[tuple[str, str]] = []
        for chunk in cookie_hdr.split(";"):
            chunk = chunk.strip()
            if not chunk or "=" not in chunk:
                continue
            name, _, value = chunk.partition("=")
            name = name.strip()
            if not name:
                continue
            cookies.append((name, value.strip()))

        if not cookies:
            return []

        oob_domain = _extract_oob_domain(self.oob_correlator)
        if not oob_domain:
            return []

        vt = get_vuln_type("blind_sqli")
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"
        out: list[Finding] = []

        for cookie_name, _orig in cookies[:10]:
            finding = Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:BLIND_SQLI-CONFIRMED",
                category=vt.label,
                url=url,
                field_name=cookie_name,
                severity=vt.default_severity,
                confidence="LOW",
                confidence_score=0,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"Blind SQLi payload submitted in cookie "
                    f"'{cookie_name}'. Awaiting out-of-band callback."
                ),
                evidence=f"Cookie: {cookie_name}",
                evidence_type=EvidenceType.OOB.value,
                mitigation=vt.default_mitigation,
                verdict="UNCERTAIN",
                affected_urls=[url],
            )
            correlation_id = self.oob_correlator.register_injection(
                finding, scan_id, vuln_class="blind_sqli",
            )
            payloads = all_payloads_for_class(
                "blind_sqli", correlation_id, oob_domain,
            )
            if not payloads:
                continue

            fired = False
            for payload in payloads[:3]:
                new_pairs = [
                    (n, payload if n == cookie_name else v)
                    for n, v in cookies
                ]
                new_cookie = "; ".join(
                    f"{n}={v}" for n, v in new_pairs
                )
                new_headers = dict(headers or {})
                for k in list(new_headers.keys()):
                    if k.lower() == "cookie":
                        new_headers[k] = new_cookie
                        break
                else:
                    new_headers["Cookie"] = new_cookie

                try:
                    await self._send(
                        context, method, url, body, new_headers,
                    )
                    fired = True
                except Exception:
                    continue

            if not fired:
                continue

            finding.payload = payloads[0]
            finding.evidence = (
                f"Cookie: {cookie_name}\n"
                f"Payload: {payloads[0][:200]}"
            )
            out.append(finding)
            logger.info(
                "OOB: submitted blind_sqli to XHR cookie %s",
                cookie_name,
            )

        return out

    # ================================================================
    # OOB finding factory
    # ================================================================
    def _oob_finding_for(
        self, method, url, field_name, location, vt, vtype,
    ) -> Finding:
        return Finding(
            source=FindingSource.DAST.value,
            rule_id=f"DAST:XHR:{vtype.upper()}-CONFIRMED",
            category=vt.label,
            url=url,
            field_name=field_name,
            severity=vt.default_severity,
            confidence="LOW",
            confidence_score=0,
            cwe=[vt.cwe],
            owasp=[vt.owasp],
            description=(
                f"OOB payload submitted to {method} {url} "
                f"{location} field '{field_name}'. Awaiting callback."
            ),
            evidence=(
                f"{method} {url} — {location} field '{field_name}'"
            ),
            evidence_type=EvidenceType.OOB.value,
            mitigation=vt.default_mitigation,
            verdict="UNCERTAIN",
            affected_urls=[url],
        )

    # ================================================================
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
            oob_confirmed=bool(
                result.confirmed and result.evidence_type == "oob"
            ),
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