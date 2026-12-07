"""Walk an OpenAPI spec and inject payloads into every parameter.

For each endpoint:

  1. Build a benign baseline request. Path params are filled with
     ``1``, query params with a benign string, body fields with type
     defaults, and header params with their spec example value.

  2. Send it and record the response as the baseline.

  3. For each injectable parameter (path, query, body field), ask
     ``field_classifier.classify_field`` which attack types the
     parameter name suggests. When the classifier returns nothing —
     common for terse API names like ``s`` or ``q`` — fall back to a
     default set based on the schema type.

  4. For any parameter whose name looks like an ID, iterate a small
     range and diff the responses. Different content with the same
     shape is an IDOR candidate.

OOB dispatch
------------
When ``config.oob.enabled`` is True, each candidate for a class
that supports OOB (blind SSRF, blind XXE, blind SQLi, Log4Shell)
also produces an OOB payload in addition to the in-band one.

WAF-aware payloads
------------------
When a WAF is detected (``config.waf_evasion.detected_waf``), the
in-band SQLi and XSS payload sets include per-WAF tampered
variants via ``build_payload_set(waf_name=...)``. On a target with
no WAF, the sets are unchanged.
"""
from __future__ import annotations

import hashlib
import html as html_mod
import logging
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlencode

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

from .openapi_discovery import APIEndpoint, APIParameter, OpenAPISpec

logger = logging.getLogger(__name__)


_MAX_PAYLOADS_PER_PARAM = 8
_MAX_VULN_TYPES_PER_PARAM = 3
_IDOR_RANGE = 20
_MIN_CONFIDENCE = 70


_ID_LIKE = re.compile(
    r"^(id|_id|uuid|guid|.*_id|.*Id|.*ID|.*_uuid)$"
)


_OOB_CLASSES_FOR_REST = frozenset({
    "blind_ssrf",
    "blind_rce",
    "blind_sqli",
    "blind_xxe",
    "log4shell",
})


def _fallback_candidates(schema_type: str) -> list[FieldSignal]:
    t = (schema_type or "string").lower()
    if t in ("integer", "number"):
        return [FieldSignal("sqli", 60, "numeric parameter (fallback)")]
    if t == "string":
        return [
            FieldSignal("sqli", 55, "string parameter (fallback)"),
            FieldSignal("rce", 45, "string parameter (fallback)"),
            FieldSignal("ssti", 45, "string parameter (fallback)"),
        ]
    return []


def _is_xml_content_type(ctype: str) -> bool:
    return "xml" in (ctype or "").lower()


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


class OpenAPIWalker:
    """Enumerate a spec's endpoints and inject payloads."""

    def __init__(
        self,
        spec,
        config,
        confirmer,
        oob_correlator=None,
    ) -> None:
        self.spec = spec
        self.config = config
        self.confirmer = confirmer
        self.oob_correlator = oob_correlator
        self._endpoints_scanned = 0
        self._params_tested = 0

    def _oob_enabled(self) -> bool:
        if self.oob_correlator is None:
            return False
        oob_cfg = getattr(self.config, "oob", None)
        return oob_cfg is not None and bool(oob_cfg.enabled)

    async def run(self, context: BrowserContext) -> list[Finding]:
        findings: list[Finding] = []
        for endpoint in self.spec.endpoints:
            # Auth-gated endpoints are a high-value target class: test
            # them even when no auth context is configured. If the scan
            # is anonymous, annotate any resulting finding instead of
            # silently omitting the endpoint.
            auth_gated = bool(getattr(endpoint, "requires_auth", False))
            has_auth_context = bool(any(
                getattr(self.config, attr, None)
                for attr in (
                    "auth", "auth_config", "auth_context", "auth_headers",
                )
            ))
            anonymous_auth_gated = auth_gated and not has_auth_context
            if anonymous_auth_gated:
                logger.info(
                    "Auth-gated endpoint %s %s: no auth context "
                    "configured — testing anonymously and annotating "
                    "any findings",
                    endpoint.method, endpoint.path,
                )
            try:
                ep_findings = await self._scan_endpoint(context, endpoint)
            except Exception as e:
                logger.debug(
                    "Endpoint %s %s failed: %s",
                    endpoint.method, endpoint.path, e,
                )
                ep_findings = []
            if anonymous_auth_gated:
                for finding in ep_findings:
                    finding.filter_reason = "auth-gated-endpoint"
                    finding.description = (
                        "Auth-gated endpoint tested without an auth "
                        "context. " + (finding.description or "")
                    )
            findings.extend(ep_findings)
        logger.info(
            "OpenAPI walker complete: %d endpoints, %d params, "
            "%d findings",
            self._endpoints_scanned, self._params_tested, len(findings),
        )
        return findings

    def _header_params(self, endpoint: APIEndpoint) -> dict[str, str]:
        headers: dict[str, str] = {}
        for p in endpoint.parameters:
            if p.location == "header":
                headers[p.name] = p.example or "test"
        return headers

    async def _scan_endpoint(self, context, endpoint) -> list[Finding]:
        out: list[Finding] = []
        self._endpoints_scanned += 1

        baseline_url = self._build_url(endpoint, {})
        baseline_body = self._build_body(endpoint, {})
        baseline = await self._send(
            context, endpoint, baseline_url, baseline_body,
        )
        if baseline is None:
            return out
        base_text, base_status, base_elapsed = baseline
        if base_status >= 500:
            return out

        for param in endpoint.parameters:
            if param.location not in ("path", "query"):
                continue
            out.extend(await self._test_param(
                context, endpoint, param,
                baseline_url, baseline_body,
                base_text, base_elapsed,
            ))

        for field_name, field_type in endpoint.body_properties.items():
            fake_param = APIParameter(
                name=field_name, location="body",
                schema_type=str(field_type),
            )
            out.extend(await self._test_param(
                context, endpoint, fake_param,
                baseline_url, baseline_body,
                base_text, base_elapsed,
            ))

        for param in endpoint.parameters:
            if param.location not in ("path", "query"):
                continue
            if not _ID_LIKE.match(param.name):
                continue
            idor = await self._test_idor(
                context, endpoint, param,
                baseline_url, baseline_body, base_status,
            )
            if idor is not None:
                out.append(idor)

        return out

    async def _test_param(
        self, context, endpoint, param,
        baseline_url, baseline_body, baseline_text, baseline_elapsed,
    ) -> list[Finding]:
        out: list[Finding] = []
        self._params_tested += 1

        candidates = classify_field(param.name, param.schema_type or "text")
        if not candidates:
            candidates = _fallback_candidates(param.schema_type)

        if (
            param.location == "body"
            and _is_xml_content_type(endpoint.body_content_type)
            and (param.schema_type or "string").lower() in ("string", "text", "")
            and not any(c.vuln_type == "xxe" for c in candidates)
        ):
            candidates.insert(0, FieldSignal(
                "xxe", 80, "XML request body (content-type override)",
            ))

        if not candidates:
            logger.debug(
                "No candidates for %s %s param=%s type=%s",
                endpoint.method, endpoint.path,
                param.name, param.schema_type,
            )
            return out

        logger.info(
            "Testing %s %s param=%s type=%s ctype=%s -> %s",
            endpoint.method, endpoint.path,
            param.name, param.schema_type,
            endpoint.body_content_type or "(none)",
            [(c.vuln_type, c.weight) for c in candidates],
        )

        waf = self.config.waf_evasion
        waf_name = detected_waf(self.config)

        for sig in candidates[:_MAX_VULN_TYPES_PER_PARAM]:
            vtype = sig.vuln_type
            payloads = build_payload_set(
                vuln_type=vtype,
                waf_level=waf.level,
                include_latest=True,
                include_evasion=waf.enabled,
                max_evasion=waf.max_evasion_payloads_per_input,
                waf_name=waf_name,
            )
            if not payloads:
                continue
            # Respect the scanner-wide cap so OpenAPI testing tries
            # the same number of payloads per parameter as the DOM
            # injector. On a WAF'd target the front of the list is
            # now the vendored WAF-specific bucket, so a small cap
            # still hits the highest-value payloads.
            cap = int(getattr(
                self.config, "max_payloads_per_input",
                _MAX_PAYLOADS_PER_PARAM,
            ))
            for payload in payloads[:cap]:
                result = await self._attempt(
                    context, endpoint, param, payload, vtype,
                    baseline_url, baseline_body,
                    baseline_text, baseline_elapsed,
                )
                if result is None:
                    continue
                if result.confirmed and result.confidence >= _MIN_CONFIDENCE:
                    out.append(self._build_finding(
                        endpoint, param, vtype, payload, result,
                    ))
                    break

        if self._oob_enabled():
            out.extend(await self._test_param_oob(
                context, endpoint, param, candidates,
                baseline_url, baseline_body,
            ))

        return out

    async def _test_param_oob(
        self, context, endpoint, param, candidates,
        baseline_url, baseline_body,
    ) -> list[Finding]:
        out: list[Finding] = []
        oob_domain = _extract_oob_domain(self.oob_correlator)
        if not oob_domain:
            logger.debug(
                "OOB enabled but cannot derive domain; skipping OOB "
                "for %s %s param=%s",
                endpoint.method, endpoint.path, param.name,
            )
            return out

        scan_id = getattr(self.config, "_scan_id", "") or "unknown"

        oob_classes: list[str] = [
            c.vuln_type for c in candidates
            if c.vuln_type in _OOB_CLASSES_FOR_REST
        ]
        if (
            not oob_classes
            and (param.schema_type or "string").lower() in ("string", "")
        ):
            oob_classes = ["blind_ssrf", "blind_rce"]

        for vtype in oob_classes:
            if not supports_oob(vtype):
                continue
            vt = get_vuln_type(vtype)

            finding = Finding(
                source=FindingSource.DAST.value,
                rule_id=f"DAST:{vtype.upper()}-CONFIRMED",
                category=vt.label,
                url=self.spec.base_url.rstrip("/") + "/"
                + endpoint.path.lstrip("/"),
                field_name=param.name,
                severity=vt.default_severity,
                confidence="LOW",
                confidence_score=0,
                cwe=[vt.cwe],
                owasp=[vt.owasp],
                description=(
                    f"OOB payload submitted to '{param.name}' "
                    f"({param.location}). Awaiting callback."
                ),
                evidence=(
                    f"{endpoint.method} {endpoint.path} — "
                    f"parameter '{param.name}' ({param.location})"
                ),
                evidence_type=EvidenceType.OOB.value,
                mitigation=vt.default_mitigation,
                verdict="UNCERTAIN",
                affected_urls=[finding_url(self.spec, endpoint)],
            )
            correlation_id = self.oob_correlator.register_injection(
                finding, scan_id, vuln_class=vtype,
            )
            payloads = all_payloads_for_class(
                vtype, correlation_id, oob_domain,
            )
            if not payloads:
                continue
            payload = payloads[0]

            try:
                if param.location in ("path", "query"):
                    url = self._build_url(endpoint, {param.name: payload})
                    body = baseline_body
                elif vtype == "blind_xxe":
                    url = baseline_url
                    body = payload
                else:
                    url = baseline_url
                    body = self._build_body(
                        endpoint, {param.name: payload},
                    )

                await self._send(context, endpoint, url, body)
            except Exception as e:
                logger.debug(
                    "OOB payload attempt failed for %s %s: %s",
                    endpoint.method, endpoint.path, e,
                )
                continue

            finding.payload = payload
            finding.evidence = (
                f"{endpoint.method} {endpoint.path} — "
                f"parameter '{param.name}' ({param.location})\n"
                f"Payload: {payload[:200]}"
            )
            out.append(finding)
            logger.info(
                "OOB: submitted %s to %s %s param=%s",
                vtype, endpoint.method, endpoint.path, param.name,
            )

        return out

    async def _attempt(
        self, context, endpoint, param, payload, vtype,
        baseline_url, baseline_body, baseline_text, baseline_elapsed,
    ) -> Optional[ConfirmationResult]:
        try:
            if param.location in ("path", "query"):
                url = self._build_url(endpoint, {param.name: payload})
                body = baseline_body
            elif param.location == "body" and vtype == "xxe":
                url = baseline_url
                body = payload
                logger.debug(
                    "XXE: sending full-body payload to %s %s",
                    endpoint.method, endpoint.path,
                )
            else:
                url = baseline_url
                body = self._build_body(endpoint, {param.name: payload})

            t0 = time.time()
            resp = await self._send(context, endpoint, url, body)
            if resp is None:
                return None
            text, _status, _elapsed = resp
            elapsed = int((time.time() - t0) * 1000)

            result = self.confirmer.confirm(
                vtype, payload, text, baseline_text,
                elapsed, baseline_elapsed,
            )
            if vtype == "xxe":
                logger.info(
                    "XXE result for %s %s: confirmed=%s conf=%d "
                    "evidence=%s | response[:120]=%r",
                    endpoint.method, endpoint.path,
                    result.confirmed, result.confidence,
                    result.evidence[:80],
                    text[:120],
                )
            return result
        except Exception as e:
            logger.debug("Payload attempt failed: %s", e)
            return None

    async def _test_idor(
        self, context, endpoint, param,
        baseline_url, baseline_body, baseline_status,
    ) -> Optional[Finding]:
        bodies: dict[str, str] = {}
        for i in range(1, _IDOR_RANGE + 1):
            try:
                url = self._build_url(endpoint, {param.name: str(i)})
                resp = await self._send(context, endpoint, url, baseline_body)
                if resp is None:
                    continue
                text, status, _ = resp
                if status >= 500:
                    continue
                bodies[str(i)] = text[:5000]
                if i >= 6:
                    hashes = {
                        hashlib.sha256(t.encode("utf-8", errors="ignore"))
                        .hexdigest()[:12]
                        for t in bodies.values()
                    }
                    if len(hashes) >= 3:
                        break
            except Exception:
                continue

        if len(bodies) < 3:
            return None
        hashes = {
            hashlib.sha256(t.encode("utf-8", errors="ignore")).hexdigest()[:12]
            for t in bodies.values()
        }
        distinct = len(hashes)
        if distinct < 3:
            return None
        lengths = [len(t) for t in bodies.values()]
        avg_len = sum(lengths) / len(lengths)
        if avg_len < 100:
            return None
        variance = max(lengths) - min(lengths)
        if variance > avg_len * 0.5:
            return None

        return Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:OPENAPI:IDOR",
            category="Broken Access Control",
            url=baseline_url,
            field_name=param.name,
            severity="HIGH",
            confidence="MEDIUM",
            confidence_score=75,
            cwe=["CWE-639"],
            owasp=["A01:2021"],
            description=(
                f"{endpoint.method} {endpoint.path} returned "
                f"{distinct} distinct responses across {len(bodies)} "
                f"values of '{param.name}'. Suggestive of IDOR."
            ),
            evidence=(
                f"Tested {param.name}=1..{_IDOR_RANGE}, "
                f"{distinct} distinct bodies of similar size"
            ),
            evidence_type=EvidenceType.VISUAL.value,
            mitigation=(
                "Verify that the caller is authorized to access the "
                "resource identified by the parameter."
            ),
            verdict="UNCERTAIN",
            affected_urls=[baseline_url],
        )

    def _build_url(self, endpoint, overrides) -> str:
        path = endpoint.path
        query_pairs: list[tuple[str, str]] = []
        for p in endpoint.parameters:
            if p.location not in ("path", "query"):
                continue
            value = overrides.get(p.name)
            if value is None:
                if p.example:
                    value = p.example
                elif p.schema_type in ("integer", "number"):
                    value = "1"
                else:
                    value = "test"
            if p.location == "path":
                path = path.replace(
                    "{" + p.name + "}", quote(str(value), safe="")
                )
            elif p.location == "query":
                query_pairs.append((p.name, str(value)))
        url = self.spec.base_url.rstrip("/") + "/" + path.lstrip("/")
        if query_pairs:
            url += "?" + urlencode(query_pairs)
        return url

    def _build_body(self, endpoint, overrides) -> Optional[Any]:
        if not endpoint.body_properties:
            if _is_xml_content_type(endpoint.body_content_type):
                return self._build_xml_body(endpoint, overrides)
            return None

        if _is_xml_content_type(endpoint.body_content_type):
            return self._build_xml_body(endpoint, overrides)

        body: dict[str, Any] = {}
        for name, stype in endpoint.body_properties.items():
            if name in overrides:
                body[name] = overrides[name]
                continue
            if stype in ("integer", "number"):
                body[name] = 1
            elif stype == "boolean":
                body[name] = False
            elif stype == "array":
                body[name] = []
            elif stype == "object":
                body[name] = {}
            else:
                body[name] = "test"
        return body

    def _build_xml_body(self, endpoint, overrides) -> str:
        def _default_for(stype: str) -> str:
            if stype in ("integer", "number"):
                return "1"
            if stype == "boolean":
                return "false"
            return "test"

        props = list(endpoint.body_properties.items())

        if not props:
            return (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<root>test</root>'
            )

        parts: list[str] = ['<?xml version="1.0" encoding="UTF-8"?>']
        if len(props) == 1:
            name, stype = props[0]
            value = overrides.get(name, _default_for(stype))
            parts.append(
                f"<{name}>{html_mod.escape(str(value))}</{name}>"
            )
        else:
            parts.append("<root>")
            for name, stype in props:
                value = overrides.get(name, _default_for(stype))
                parts.append(
                    f"<{name}>{html_mod.escape(str(value))}</{name}>"
                )
            parts.append("</root>")
        return "".join(parts)

    async def _send(
        self, context, endpoint, url, body,
    ) -> Optional[tuple[str, int, int]]:
        try:
            t0 = time.time()
            headers: dict[str, str] = {}
            headers.update(self._header_params(endpoint))
            kwargs: dict[str, Any] = {"timeout": 8000, "max_redirects": 3}

            if body is not None:
                ctype = endpoint.body_content_type or "application/json"
                headers["Content-Type"] = ctype
                if isinstance(body, str):
                    kwargs["data"] = body.encode("utf-8")
                elif isinstance(body, (bytes, bytearray)):
                    kwargs["data"] = bytes(body)
                else:
                    kwargs["data"] = body

            if headers:
                kwargs["headers"] = headers

            method = endpoint.method.upper()
            if method == "GET":
                resp = await context.request.get(url, **kwargs)
            elif method == "POST":
                resp = await context.request.post(url, **kwargs)
            elif method == "PUT":
                resp = await context.request.put(url, **kwargs)
            elif method == "PATCH":
                resp = await context.request.patch(url, **kwargs)
            elif method == "DELETE":
                resp = await context.request.delete(url, **kwargs)
            else:
                resp = await context.request.fetch(url, method=method, **kwargs)

            text = await resp.text()
            return text, resp.status, int((time.time() - t0) * 1000)
        except Exception as e:
            logger.debug("Request %s %s failed: %s", endpoint.method, url, e)
            return None

    def _build_finding(self, endpoint, param, vtype, payload, result):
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
        full_url = (
            self.spec.base_url.rstrip("/") + "/"
            + endpoint.path.lstrip("/")
        )
        return Finding(
            source=FindingSource.DAST.value,
            rule_id=f"DAST:OPENAPI:{vtype.upper()}-CONFIRMED",
            category=vt.label,
            url=full_url,
            field_name=param.name,
            severity=severity,
            confidence="HIGH" if result.confidence >= 85 else "MEDIUM",
            confidence_score=result.confidence,
            cwe=[vt.cwe],
            owasp=[vt.owasp],
            description=result.evidence,
            evidence=(
                f"{endpoint.method} {endpoint.path} — "
                f"parameter '{param.name}' ({param.location})"
            ),
            evidence_type=result.evidence_type,
            payload=payload,
            mitigation=vt.default_mitigation,
            verdict="TRUE_POSITIVE",
            affected_urls=[full_url],
        )


def finding_url(spec, endpoint) -> str:
    """Build the full URL for a finding's endpoint."""
    return (
        spec.base_url.rstrip("/") + "/" + endpoint.path.lstrip("/")
    )