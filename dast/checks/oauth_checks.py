"""OAuth 2.0 / OIDC misconfiguration check (page-scoped).

Discovers OAuth endpoints from the current URL, page links/forms and
well-known probes, then conservatively tests for missing state/nonce,
redirect_uri allowlist bypass, implicit flow, PKCE downgrade and scope
escalation. A finding requires a direct Location/body signal.
"""
from __future__ import annotations

import json
import logging
from typing import List
from urllib.parse import (
    parse_qsl, urlencode, urljoin, urlparse, urlunparse,
)

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_DISCOVERY_PATHS = (
    "/.well-known/openid-configuration",
    "/oauth/authorize",
    "/oidc/authorize",
)

_MAX_DISCOVERED_URLS = 6
_MAX_REQUESTS = 12
_MAX_FINDINGS = 3
_MAX_REDIRECT_VARIANTS = 4

_OAUTH_MARKERS = ("/authorize", "/oauth", "/oidc", "openid", "oauth2")


def _is_oauth_url(u: str) -> bool:
    low = u.lower()
    return any(m in low for m in _OAUTH_MARKERS)


def _set_param(pairs, key, value):
    out = []
    replaced = False
    for k, v in pairs:
        if k == key and not replaced:
            out.append((k, value))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((key, value))
    return out


def _remove_param(pairs, key):
    return [(k, v) for k, v in pairs if k != key]


def _redirect_variants(trusted: str):
    return [
        "https://evil.example.com/callback",
        f"https://{trusted}.evil.example.com/callback",
        f"https://{trusted}@evil.example.com/callback",
        "https://EVIL.EXAMPLE.COM/callback",
        f"https://{trusted}/../evil",
    ]


class OAuthMisconfigCheck(BaseCheck):
    name = "oauth-misconfig"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        # Authorization endpoints and discovery documents are host-level
        # resources — re-probing them from every crawled page would be
        # pure overhead.
        if target_host in self._tested_hosts:
            return out
        self._tested_hosts.add(target_host)
        budget = {"n": 0}

        async def fetch(u: str):
            if budget["n"] >= _MAX_REQUESTS:
                return None
            budget["n"] += 1
            try:
                resp = await context.request.get(
                    u, timeout=8000, max_redirects=0,
                )
                body = await resp.text()
                return (
                    resp.status,
                    (resp.headers.get("location", "") or ""),
                    body or "",
                )
            except Exception as e:
                logger.debug("OAuth check: request to %s failed: %s", u, e)
                return None

        vt = get_vuln_type("oauth_misconfig")

        def add_finding(rule_suffix, test_url, changed_param, changed_value,
                        description, detail, payload):
            if len(out) >= _MAX_FINDINGS:
                return
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id=f"DAST:OAUTH-{rule_suffix}",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe],
                owasp=[vt.owasp],
                description=description,
                evidence=(
                    f"Endpoint: {test_url}\n"
                    f"Parameter changed: {changed_param} = {changed_value}\n"
                    f"{detail}"
                ),
                evidence_type=EvidenceType.STATIC.value,
                payload=payload,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=None,
            ))

        # ---- discovery -------------------------------------------------
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        trusted = target_host or parsed.netloc

        candidates: List[str] = []

        def add_candidate(u: str) -> None:
            if u and u not in candidates:
                candidates.append(u)

        if _is_oauth_url(url):
            add_candidate(url)

        try:
            hrefs = await page.locator("a[href]").evaluate_all(
                "(els) => els.map(e => e.getAttribute('href'))"
            )
            actions = await page.locator("form[action]").evaluate_all(
                "(els) => els.map(e => e.getAttribute('action'))"
            )
        except Exception as e:
            logger.debug("OAuth check: link discovery failed: %s", e)
            hrefs, actions = [], []

        for raw in list(hrefs or []) + list(actions or []):
            if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            resolved = urljoin(url, raw)
            if _is_oauth_url(resolved):
                add_candidate(resolved)

        for p in _DISCOVERY_PATHS:
            add_candidate(origin + p)

        def _priority(u: str) -> int:
            path = urlparse(u).path.lower()
            if "openid-configuration" in path or ".well-known" in path:
                return 0
            if any(m in path for m in ("/authorize", "/oauth", "/oidc")):
                return 1
            return 2

        candidates.sort(key=_priority)
        candidates = candidates[:_MAX_DISCOVERED_URLS]

        s256_supported = False
        oidc = False

        for cand in candidates:
            path = urlparse(cand).path.lower()
            is_discovery = "openid-configuration" in path
            is_probe = path in _DISCOVERY_PATHS
            if not (is_discovery or is_probe):
                continue
            resp = await fetch(cand)
            if resp is None:
                continue
            _, _loc, body = resp
            if is_discovery:
                try:
                    doc = json.loads(body)
                except Exception:
                    doc = None
                if isinstance(doc, dict) and "response_types_supported" in doc:
                    oidc = True
                    rts = doc.get("response_types_supported") or []
                    methods = doc.get("code_challenge_methods_supported") or []
                    s256_supported = any(
                        str(m).lower() == "s256" for m in methods
                    )
                    if any(str(t).lower() == "token" for t in rts):
                        add_finding(
                            "IMPLICIT-FLOW", cand,
                            "response_types_supported", "token",
                            (
                                "The OIDC discovery document advertises the "
                                "implicit flow ('token' in "
                                "response_types_supported), exposing access "
                                "tokens in the URL fragment."
                            ),
                            f"Discovery document at {cand} lists "
                            f"response_types_supported={rts!r}",
                            urlencode({"response_types_supported": "token"}),
                        )

        # ---- authorize endpoints ---------------------------------------
        authorize = [
            c for c in candidates
            if "authorize" in urlparse(c).path.lower()
        ]
        if not authorize:
            return out

        auth_url = authorize[0]
        ap = urlparse(auth_url)
        pairs = parse_qsl(ap.query, keep_blank_values=True)
        if not pairs:
            pairs = [
                ("response_type", "code"),
                ("client_id", "oauth_probe"),
                ("redirect_uri", origin + "/callback"),
                ("scope", "openid profile"),
                ("state", "fusen_state_probe"),
                ("nonce", "fusen_nonce_probe"),
            ]
            if s256_supported:
                pairs += [
                    ("code_challenge", "fusen_challenge_probe"),
                    ("code_challenge_method", "S256"),
                ]
        for k, v in pairs:
            if k == "scope" and "openid" in v.lower():
                oidc = True

        def build(new_pairs) -> str:
            return urlunparse((
                ap.scheme, ap.netloc, ap.path, "", urlencode(new_pairs), "",
            ))

        # (a) missing state
        if len(out) < _MAX_FINDINGS:
            missing_state = _remove_param(pairs, "state")
            turl = build(missing_state)
            resp = await fetch(turl)
            if resp:
                _status, loc, _body = resp
                if loc and "code=" in loc.lower():
                    add_finding(
                        "MISSING-STATE", turl, "state", "<omitted>",
                        (
                            "The authorize endpoint issues an authorization "
                            "code even when 'state' is absent, enabling "
                            "login-CSRF."
                        ),
                        f"Location: {loc}",
                        urlencode(missing_state),
                    )

        # (b) redirect_uri allowlist bypass
        for variant in _redirect_variants(trusted)[:_MAX_REDIRECT_VARIANTS]:
            if len(out) >= _MAX_FINDINGS:
                break
            bypass_pairs = _set_param(pairs, "redirect_uri", variant)
            turl = build(bypass_pairs)
            resp = await fetch(turl)
            if resp:
                _status, loc, _body = resp
                if loc and loc.lower().startswith(variant.lower()):
                    add_finding(
                        "REDIRECT-URI-BYPASS", turl,
                        "redirect_uri", variant,
                        (
                            "The authorize endpoint redirects to an "
                            "attacker-controlled redirect_uri despite an "
                            "allowlist, enabling authorization code theft."
                        ),
                        f"Location: {loc}",
                        urlencode(bypass_pairs),
                    )
                    break

        # (c) response_type=token -> fragment token
        if len(out) < _MAX_FINDINGS:
            tok_pairs = _set_param(pairs, "response_type", "token")
            turl = build(tok_pairs)
            resp = await fetch(turl)
            if resp:
                _status, loc, body = resp
                if ("access_token" in loc.lower() and "#" in loc) or (
                    "access_token" in body.lower() and "#" in body
                ):
                    add_finding(
                        "IMPLICIT-FLOW-ACCEPTED", turl,
                        "response_type", "token",
                        (
                            "The authorize endpoint accepts "
                            "response_type=token and returns an access token "
                            "in the URL fragment (implicit flow)."
                        ),
                        f"Location: {loc}",
                        urlencode(tok_pairs),
                    )

        # (d) PKCE downgrade
        if s256_supported and len(out) < _MAX_FINDINGS:
            pkce_pairs = _remove_param(
                _remove_param(pairs, "code_challenge"),
                "code_challenge_method",
            )
            turl = build(pkce_pairs)
            resp = await fetch(turl)
            if resp:
                _status, loc, body = resp
                if "code=" in loc.lower() or (
                    "code" in body.lower() and "access_token" in body.lower()
                ):
                    add_finding(
                        "PKCE-DOWNGRADE", turl,
                        "code_challenge", "<omitted>",
                        (
                            "Discovery advertises S256 PKCE support, yet the "
                            "authorize endpoint issues a code with no "
                            "code_challenge present."
                        ),
                        f"Location: {loc}",
                        urlencode(pkce_pairs),
                    )

        # (e) nonce missing on an OIDC flow
        if oidc and len(out) < _MAX_FINDINGS:
            nonce_pairs = _set_param(
                _remove_param(pairs, "nonce"), "scope", "openid"
            )
            turl = build(nonce_pairs)
            resp = await fetch(turl)
            if resp:
                _status, loc, body = resp
                if ("id_token" in loc.lower() or "code=" in loc.lower()
                        or "id_token" in body.lower()):
                    add_finding(
                        "MISSING-NONCE", turl, "nonce", "<omitted>",
                        (
                            "The OIDC authorize flow succeeds without a "
                            "nonce, leaving ID tokens open to replay."
                        ),
                        f"Location: {loc}",
                        urlencode(nonce_pairs),
                    )

        # (f) scope manipulation adding admin
        if len(out) < _MAX_FINDINGS:
            current_scope = ""
            for k, v in pairs:
                if k == "scope":
                    current_scope = v
                    break
            new_scope = (current_scope + " admin").strip()
            scope_pairs = _set_param(pairs, "scope", new_scope)
            turl = build(scope_pairs)
            resp = await fetch(turl)
            if resp:
                _status, loc, body = resp
                if ("admin" in loc.lower()
                        or ("admin" in body.lower()
                            and "scope" in body.lower())):
                    add_finding(
                        "SCOPE-MANIPULATION", turl, "scope", new_scope,
                        (
                            "The authorize endpoint accepts a client-supplied "
                            "'admin' scope reflected in the response, so "
                            "scope allowlists are not enforced."
                        ),
                        f"Location: {loc}",
                        urlencode(scope_pairs),
                    )

        return out
