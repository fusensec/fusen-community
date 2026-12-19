"""Walk a GraphQL schema and inject payloads into every argument.

Introspection happens in two passes:

  1. Enumerate operations (queries + mutations) and their arguments.

  2. For each compound return type, fetch its fields. The walker
     then builds queries with a *valid* selection set. Without this,
     GraphQL servers reject `{ paste(id: 1) }` with "must have a
     selection of subfields" and the walker silently skips every
     operation.

Falls back to `{ __typename }` when a return type's fields cannot
be fetched — always a valid selection, though it returns less
information for IDOR comparison.

"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any, Optional

from playwright.async_api import BrowserContext

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.confirmer import ConfirmationResult, FindingConfirmer
from dast.injectors.field_classifier import FieldSignal, classify_field
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type

from ..injectors.waf_context import detected_waf

logger = logging.getLogger(__name__)


_OPERATIONS_QUERY = """
{
  __schema {
    queryType {
      fields {
        name
        type { kind name ofType { kind name ofType { kind name } } }
        args { name type { kind name ofType { kind name } } }
      }
    }
    mutationType {
      fields {
        name
        type { kind name ofType { kind name ofType { kind name } } }
        args { name type { kind name ofType { kind name } } }
      }
    }
  }
}
"""

_FIELDS_QUERY = """
query($name: String!) {
  __type(name: $name) {
    name
    fields {
      name
      type { kind name ofType { kind name ofType { kind name } } }
    }
  }
}
"""

_MAX_PAYLOADS_PER_ARG = 8
_MAX_VULN_TYPES_PER_ARG = 3
_IDOR_RANGE = 20
_MIN_CONFIDENCE = 70
_MAX_OPS_TO_TEST = 40
_MAX_DEPTH = 15
_MAX_SELECTION_FIELDS = 6
_MAX_SELECTION_DEPTH = 2

_SCALAR_KINDS = {"SCALAR", "ENUM"}
_SKIP_SELECT_FIELDS = {"__typename"}

def _fallback_candidates(schema_type: str) -> list[FieldSignal]:
    t = (schema_type or "string").lower()
    if t in ("id", "int", "integer", "number"):
        return [FieldSignal("sqli", 60, "numeric GraphQL arg (fallback)")]
    if t == "string":
        return [
            FieldSignal("sqli", 55, "string GraphQL arg (fallback)"),
            FieldSignal("ssti", 45, "string GraphQL arg (fallback)"),
            FieldSignal("rce", 45, "string GraphQL arg (fallback)"),
        ]
    return []


class GraphQLWalker:
    """Enumerate a GraphQL schema and inject payloads."""

    def __init__(
        self,
        endpoint,
        config,
        confirmer,
    ):
        self.endpoint = endpoint
        self.config = config
        self.confirmer = confirmer
        self._fields_by_type: dict[str, list[tuple[str, str, str]]] = {}

    async def run(self, context: BrowserContext) -> list[Finding]:
        findings: list[Finding] = []

        schema = await self._introspect_operations(context)
        if not schema:
            logger.info(
                "GraphQL walker: introspection failed at %s",
                self.endpoint,
            )
            return findings

        queries = _iter_operations(schema, "queryType")
        mutations = _iter_operations(schema, "mutationType")
        logger.info(
            "GraphQL walker: %d queries, %d mutations at %s",
            len(queries), len(mutations), self.endpoint,
        )

        type_names = _collect_return_types(queries + mutations)
        await self._fetch_return_types(context, type_names)

        deep = await self._test_deep_nesting(context)
        if deep is not None:
            findings.append(deep)

        batch = await self._test_batching(
            context, (queries + mutations)[:2],
        )
        if batch is not None:
            findings.append(batch)

        for op in (queries + mutations)[:_MAX_OPS_TO_TEST]:
            try:
                findings.extend(await self._test_operation(context, op))
            except Exception as e:
                logger.debug("Operation %s failed: %s", op.get("name"), e)

        logger.info(
            "GraphQL walker complete: %d findings at %s",
            len(findings), self.endpoint,
        )
        return findings

    # ----------------------------------------------------------------
    async def _introspect_operations(
        self, context: BrowserContext,
    ) -> Optional[dict]:
        try:
            resp = await context.request.post(
                self.endpoint,
                data=json.dumps({"query": _OPERATIONS_QUERY}),
                headers={"Content-Type": "application/json"},
                timeout=8000,
                max_redirects=0,
            )
            text = await resp.text()
            data = json.loads(text)
            if isinstance(data, dict):
                schema = (data.get("data") or {}).get("__schema")
                if schema:
                    return schema
        except Exception as e:
            logger.debug("Operation introspection failed: %s", e)
        return None

    async def _fetch_return_types(
        self, context: BrowserContext, type_names: set[str],
    ) -> None:
        for name in sorted(type_names):
            if name in self._fields_by_type:
                continue
            try:
                resp = await context.request.post(
                    self.endpoint,
                    data=json.dumps({
                        "query": _FIELDS_QUERY,
                        "variables": {"name": name},
                    }),
                    headers={"Content-Type": "application/json"},
                    timeout=8000,
                    max_redirects=0,
                )
                text = await resp.text()
                data = json.loads(text)
                t = (data.get("data") or {}).get("__type") or {}
                fields_raw = t.get("fields") or []
                fields: list[tuple[str, str, str]] = []
                for f in fields_raw:
                    fname = f.get("name")
                    if not fname or fname in _SKIP_SELECT_FIELDS:
                        continue
                    ftype = f.get("type") or {}
                    fkind, fname2 = _unwrap_type_full(ftype)
                    fields.append((fname, fkind, fname2 or ""))
                self._fields_by_type[name] = fields
                logger.debug(
                    "GraphQL: %s has %d fields", name, len(fields),
                )
            except Exception as e:
                logger.debug(
                    "Field introspection failed for %s: %s", name, e,
                )
                self._fields_by_type[name] = []

    # ----------------------------------------------------------------
    async def _test_operation(
        self, context: BrowserContext, op: dict,
    ) -> list[Finding]:
        out: list[Finding] = []
        name = op["name"]
        args = op.get("args") or []
        return_type = op.get("return_type") or ""

        if not args:
            return out

        baseline_query = self._build_query(name, args, {}, return_type)
        baseline = await self._send_query(context, baseline_query)
        if baseline is None:
            return out
        base_text, base_elapsed = baseline

        if '"data":null' in base_text and '"errors"' in base_text:
            logger.debug(
                "GraphQL: baseline for %s failed: %s",
                name, base_text[:200],
            )
            return out

        for arg in args:
            arg_name = arg.get("name")
            if not arg_name:
                continue
            arg_type = _unwrap_type(arg.get("type") or {})

            if arg_type in ("ID", "Int"):
                idor = await self._test_arg_idor(
                    context, name, args, arg_name, return_type,
                )
                if idor is not None:
                    out.append(idor)
                continue

            if arg_type != "String":
                continue

            candidates = classify_field(arg_name, "text")
            if not candidates:
                candidates = _fallback_candidates("string")

            for sig in candidates[:_MAX_VULN_TYPES_PER_ARG]:
                vtype = sig.vuln_type
                payloads = build_payload_set(
                    vuln_type=vtype,
                    waf_level="moderate",
                    include_latest=True,
                    include_evasion=False,
                    waf_name=detected_waf(self.config),
                )
                # Respect the scanner-wide payload cap, matching
                # the DOM injector and the other API walkers.
                cap = int(getattr(
                    self.config, "max_payloads_per_input",
                    _MAX_PAYLOADS_PER_ARG,
                ))
                for payload in payloads[:cap]:
                    query = self._build_query(
                        name, args, {arg_name: payload}, return_type,
                    )
                    sent = await self._send_query(context, query)
                    if sent is None:
                        continue
                    text, elapsed = sent
                    result = self.confirmer.confirm(
                        vtype, payload, text, base_text,
                        elapsed, base_elapsed,
                    )
                    if (
                        result.confirmed
                        and result.confidence >= _MIN_CONFIDENCE
                    ):
                        out.append(self._build_finding(
                            name, arg_name, vtype, payload, result,
                        ))
                        break

        return out

    # ----------------------------------------------------------------
    async def _test_arg_idor(
        self, context, op_name, args, arg_name, return_type,
    ) -> Optional[Finding]:
        bodies: dict[str, str] = {}
        for i in range(1, _IDOR_RANGE + 1):
            query = self._build_query(
                op_name, args, {arg_name: i}, return_type,
            )
            sent = await self._send_query(context, query)
            if sent is None:
                continue
            text, _ = sent
            bodies[str(i)] = text[:5000]
            if i >= 6:
                hashes = {
                    hashlib.sha256(t.encode("utf-8", errors="ignore"))
                    .hexdigest()[:12]
                    for t in bodies.values()
                }
                if len(hashes) >= 3:
                    break

        if len(bodies) < 3:
            return None
        hashes = {
            hashlib.sha256(t.encode("utf-8", errors="ignore"))
            .hexdigest()[:12]
            for t in bodies.values()
        }
        if len(hashes) < 3:
            return None

        return Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:GRAPHQL:IDOR",
            category="Broken Access Control",
            url=self.endpoint,
            field_name=arg_name,
            severity="HIGH",
            confidence="MEDIUM",
            confidence_score=75,
            cwe=["CWE-639"],
            owasp=["A01:2021"],
            description=(
                f"GraphQL {op_name}({arg_name}: <id>) returned "
                f"{len(hashes)} distinct responses across "
                f"{len(bodies)} values. Suggestive of IDOR."
            ),
            evidence=f"Tested {arg_name}=1..{_IDOR_RANGE}",
            evidence_type=EvidenceType.VISUAL.value,
            mitigation=(
                "Verify that the caller is authorized to access the "
                "object identified by the argument."
            ),
            verdict="UNCERTAIN",
            affected_urls=[self.endpoint],
        )

    # ----------------------------------------------------------------
    async def _test_deep_nesting(
        self, context: BrowserContext,
    ) -> Optional[Finding]:
        nested = "{" + "a{" * _MAX_DEPTH + "a" + "}" * _MAX_DEPTH + "}"
        try:
            t0 = time.time()
            resp = await context.request.post(
                self.endpoint,
                data=json.dumps({"query": nested}),
                headers={"Content-Type": "application/json"},
                timeout=15000,
                max_redirects=0,
            )
            elapsed = time.time() - t0
            await resp.text()
        except Exception:
            return None
        if elapsed < 3.0:
            return None
        return Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:GRAPHQL:DEEP_NESTING",
            category="Denial of Service",
            url=self.endpoint,
            severity="MEDIUM",
            confidence="MEDIUM",
            confidence_score=70,
            cwe=["CWE-400"],
            owasp=["A05:2021"],
            description=(
                f"A deeply nested GraphQL query ({_MAX_DEPTH} levels) "
                f"took {elapsed:.1f}s to respond."
            ),
            evidence=f"Depth {_MAX_DEPTH}, response {elapsed:.1f}s",
            evidence_type=EvidenceType.TIMING.value,
            mitigation=(
                "Enforce a maximum query depth and complexity in the "
                "GraphQL server configuration."
            ),
            verdict="TRUE_POSITIVE",
            affected_urls=[self.endpoint],
        )

    # ----------------------------------------------------------------
    async def _test_batching(
        self, context: BrowserContext, ops: list[dict],
    ) -> Optional[Finding]:
        if len(ops) < 2:
            return None
        q1 = self._build_query(
            ops[0]["name"], ops[0].get("args") or [], {},
            ops[0].get("return_type") or "",
        )
        q2 = self._build_query(
            ops[1]["name"], ops[1].get("args") or [], {},
            ops[1].get("return_type") or "",
        )
        try:
            resp = await context.request.post(
                self.endpoint,
                data=json.dumps([{"query": q1}, {"query": q2}]),
                headers={"Content-Type": "application/json"},
                timeout=8000,
                max_redirects=0,
            )
            text = await resp.text()
        except Exception:
            return None
        try:
            data = json.loads(text)
        except Exception:
            return None
        if not isinstance(data, list) or len(data) < 2:
            return None
        return Finding(
            source=FindingSource.DAST.value,
            rule_id="DAST:GRAPHQL:BATCHING",
            category="Misconfiguration",
            url=self.endpoint,
            severity="LOW",
            confidence="HIGH",
            confidence_score=90,
            cwe=["CWE-770"],
            owasp=["A05:2021"],
            description=(
                "The GraphQL endpoint accepts batched queries, which "
                "can bypass rate limits or amplify resource "
                "consumption."
            ),
            evidence=f"Batched {len(data)} queries in one request",
            evidence_type=EvidenceType.VISUAL.value,
            mitigation="Disable query batching unless required.",
            verdict="TRUE_POSITIVE",
            affected_urls=[self.endpoint],
        )

    # ----------------------------------------------------------------
    def _build_query(
        self,
        name: str,
        args: list[dict],
        overrides: dict[str, Any],
        return_type: str,
    ) -> str:
        parts: list[str] = []
        for a in args:
            arg_name = a.get("name")
            if not arg_name:
                continue
            value = overrides.get(arg_name)
            if value is None:
                t = _unwrap_type(a.get("type") or {})
                if t in ("ID", "Int"):
                    value = 1
                elif t == "String":
                    value = "test"
                elif t == "Boolean":
                    value = False
                elif t == "Float":
                    value = 1.0
                else:
                    continue
            if isinstance(value, int) and _unwrap_type(a.get("type") or {}) == "ID":
                value = str(value)
            parts.append(f"{arg_name}: {json.dumps(value)}")

        args_str = ", ".join(parts)
        selection = self._build_selection(return_type)
        if selection:
            return f"{{ {name}({args_str}) {selection} }}"
        return f"{{ {name}({args_str}) }}"

    def _build_selection(
        self, return_type: str, depth: int = _MAX_SELECTION_DEPTH,
    ) -> str:
        if not return_type or depth <= 0:
            return "{ __typename }"

        if return_type in ("String", "Int", "Float", "Boolean", "ID"):
            return ""

        fields = self._fields_by_type.get(return_type)
        if not fields:
            return "{ __typename }"

        sub_parts: list[str] = []
        for fname, fkind, ftype_name in fields[:_MAX_SELECTION_FIELDS]:
            if fkind in _SCALAR_KINDS:
                sub_parts.append(fname)
            elif fkind in ("OBJECT", "INTERFACE", "UNION"):
                sub = self._build_selection(ftype_name, depth - 1)
                sub_parts.append(f"{fname} {sub}")
        if not sub_parts:
            return "{ __typename }"
        return "{ " + " ".join(sub_parts) + " }"

    # ----------------------------------------------------------------
    async def _send_query(
        self, context: BrowserContext, query: str,
    ) -> Optional[tuple[str, int]]:
        try:
            t0 = time.time()
            resp = await context.request.post(
                self.endpoint,
                data=json.dumps({"query": query}),
                headers={"Content-Type": "application/json"},
                timeout=8000,
                max_redirects=0,
            )
            text = await resp.text()
            return text, int((time.time() - t0) * 1000)
        except Exception as e:
            logger.debug("Query failed: %s", e)
            return None

    # ----------------------------------------------------------------
    def _build_finding(
        self, op_name, arg_name, vtype, payload, result,
    ) -> Finding:
        vt = get_vuln_type(vtype)
        return Finding(
            source=FindingSource.DAST.value,
            rule_id=f"DAST:GRAPHQL:{vtype.upper()}-CONFIRMED",
            category=vt.label,
            url=self.endpoint,
            field_name=arg_name,
            severity=vt.default_severity,
            confidence="HIGH" if result.confidence >= 85 else "MEDIUM",
            confidence_score=result.confidence,
            cwe=[vt.cwe],
            owasp=[vt.owasp],
            description=result.evidence,
            evidence=(
                f"GraphQL {op_name}({arg_name}: <payload>) — "
                f"{result.evidence}"
            ),
            evidence_type=result.evidence_type,
            payload=payload,
            mitigation=vt.default_mitigation,
            verdict="TRUE_POSITIVE",
            affected_urls=[self.endpoint],
        )


# ---------------------------------------------------------------------
# Schema helpers
# ---------------------------------------------------------------------
def _iter_operations(schema: dict, root_key: str) -> list[dict]:
    root = schema.get(root_key) or {}
    fields = root.get("fields") or []
    out: list[dict] = []
    for f in fields:
        if not isinstance(f, dict):
            continue
        name = f.get("name")
        if not name:
            continue
        return_kind, return_type_name = _unwrap_type_full(
            f.get("type") or {}
        )
        out.append({
            "name": name,
            "args": f.get("args") or [],
            "return_kind": return_kind,
            "return_type": return_type_name or "",
        })
    return out


def _unwrap_type(t: Any) -> str:
    _, name = _unwrap_type_full(t)
    return name or "String"


def _unwrap_type_full(t: Any) -> tuple[str, str]:
    while isinstance(t, dict) and t.get("kind") in (
        "NON_NULL", "LIST",
    ):
        t = t.get("ofType") or {}
    if isinstance(t, dict):
        return str(t.get("kind") or ""), str(t.get("name") or "")
    return "", ""


def _collect_return_types(operations: list[dict]) -> set[str]:
    names: set[str] = set()
    for op in operations:
        rt = op.get("return_type") or ""
        rk = op.get("return_kind") or ""
        if not rt:
            continue
        if rk in _SCALAR_KINDS:
            continue
        names.add(rt)
    return names