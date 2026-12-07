"""Content-Security-Policy weakness check.

Fetches the target once and reads both ``Content-Security-Policy``
and the legacy ``X-Content-Security-Policy`` header. The policy is
split into directives and inspected for common bypass-enabling
weaknesses: permissive ``script-src`` tokens (``'unsafe-inline'``,
``'unsafe-eval'``, ``*``), and the absence of ``object-src`` or
``base-uri``. At most three findings are emitted, one per weakness,
with the offending directive quoted as evidence.
"""
from __future__ import annotations

import logging
from typing import Dict, List, Tuple

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_TIMEOUT_MS = 8000
_MAX_FINDINGS = 3

# (rule suffix, description, evidence) tuples.
_Weakness = Tuple[str, str, str]


def _parse_policy(value: str) -> Tuple[Dict[str, List[str]], Dict[str, str]]:
    """Return (directives -> source list, directives -> raw segment)."""
    directives: Dict[str, List[str]] = {}
    raw: Dict[str, str] = {}
    for part in (value or "").split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives.setdefault(name, []).extend(
            token.lower() for token in tokens[1:]
        )
        raw.setdefault(name, part)
    return directives, raw


def _weaknesses(value: str, header_name: str) -> List[_Weakness]:
    directives, raw = _parse_policy(value)
    script = directives.get("script-src", [])
    effective_script = script or directives.get("default-src", [])
    raw_script = (
        raw.get("script-src")
        or raw.get("default-src")
        or "(no script-src/default-src directive present)"
    )
    has_nonce_or_hash = any(
        source.startswith("'nonce-") or source.startswith("'sha")
        for source in effective_script
    )

    found: List[_Weakness] = []

    if "'unsafe-inline'" in effective_script:
        detail = (
            " with no nonce or hash source to restrict it"
            if not has_nonce_or_hash
            else " (nonce/hash sources are present, but unsafe-inline "
                 "still weakens the policy in older browsers)"
        )
        found.append((
            "UNSAFE-INLINE",
            f"{header_name} script-src contains 'unsafe-inline'{detail}. "
            "An attacker able to inject markup can run inline script "
            "without a valid nonce or hash, bypassing the CSP.",
            f"{header_name}: {raw_script}",
        ))

    if "'unsafe-eval'" in effective_script:
        found.append((
            "UNSAFE-EVAL",
            f"{header_name} script-src contains 'unsafe-eval'. This "
            "permits eval()/Function() and string timers, so injected "
            "script text can be executed at runtime.",
            f"{header_name}: {raw_script}",
        ))

    if "*" in effective_script:
        found.append((
            "WILDCARD",
            f"{header_name} script-src uses a wildcard ('*') source, "
            "allowing scripts to be loaded from arbitrary origins and "
            "negating the policy's script restrictions.",
            f"{header_name}: {raw_script}",
        ))

    if "object-src" not in directives:
        found.append((
            "MISSING-OBJECT-SRC",
            f"{header_name} does not declare object-src. Without it, "
            "legacy plugins and embeds can be loaded from anywhere, "
            "providing a script-execution bypass vector.",
            f"{header_name}: (object-src absent; full policy: {value})",
        ))

    if "base-uri" not in directives:
        found.append((
            "MISSING-BASE-URI",
            f"{header_name} does not declare base-uri. An injected "
            "<base> tag can redirect relative script URLs to an "
            "attacker-controlled origin.",
            f"{header_name}: (base-uri absent; full policy: {value})",
        ))

    return found


class CspBypassCheck(BaseCheck):
    """Flags CSP directives that permit script execution bypasses."""

    name = "csp-bypass"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            response = await context.request.get(url, timeout=_TIMEOUT_MS)
            headers = {
                key.lower(): value
                for key, value in (response.headers or {}).items()
            }
        except Exception as exc:
            logger.debug("CSP: failed to fetch %s: %s", url, exc)
            return out

        csp = headers.get("content-security-policy")
        legacy_csp = headers.get("x-content-security-policy")
        if not csp and not legacy_csp:
            return out

        weaknesses: List[_Weakness] = []
        if csp:
            weaknesses.extend(_weaknesses(csp, "Content-Security-Policy"))
        if legacy_csp:
            weaknesses.extend(
                _weaknesses(legacy_csp, "X-Content-Security-Policy")
            )

        vt = get_vuln_type("csp_bypass")
        seen: set = set()
        for suffix, description, evidence in weaknesses:
            if len(out) >= _MAX_FINDINGS:
                break
            if suffix in seen:
                continue
            seen.add(suffix)
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id=f"DAST:CSP-BYPASS:{suffix}",
                category=vt.label,
                url=url,
                # A missing/absent directive is a hardening observation,
                # not a confirmed exploitable bypass — keep it LOW even
                # though the registry default for CSP findings is MEDIUM.
                severity="LOW",
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=description,
                evidence=evidence,
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
            ))

        return out
