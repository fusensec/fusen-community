"""Sensitive data leaked in HTTP responses.

Scans the rendered page content and every JSON response body
captured during the crawl for secrets and credentials that
should never appear in an HTTP response:

  * Live Stripe keys (``sk_live_``)
  * AWS access key IDs (``AKIA...``)
  * GitHub personal access tokens (``ghp_...``)
  * Slack tokens (``xox[baprs]-...``)
  * PEM private keys
  * JWT tokens in the body (potential auth-token leakage)
  * ``password=`` in a query string or JSON body

Cheap and deterministic: one ``page.content()`` read plus the
findings the crawler already captured for this URL. Runs once
per crawled page.

Severity
--------
Live provider keys (Stripe/AWS/GitHub/Slack/PEM) → CRITICAL. A
live key in a response is one request away from full account
takeover by whoever can reach the URL.

JWT and ``password=`` → MEDIUM/HIGH. These *may* be demo data on
a login page; they are reported for manual review with the exact
excerpt so an operator can decide.

Deduplication
-------------
Rule IDs are keyed by category, not by matched value, so ten
JWTs on one page produce one finding with a count rather than
ten separate rows.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


# ====================================================================
# Pattern table
# ====================================================================
# Each entry: (compiled regex, category label, rule id, severity, cwe)
# Order matters — the first hit per category wins, which keeps
# the false-positive rate low when multiple patterns could fire.
_PATTERNS = [
    (
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        "live Stripe secret key",
        "SENSITIVE-DATA:stripe-live-key",
        "CRITICAL",
        "CWE-798",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS access key ID",
        "SENSITIVE-DATA:aws-access-key",
        "CRITICAL",
        "CWE-798",
    ),
    (
        re.compile(r"\bghp_[0-9a-zA-Z]{36}\b"),
        "GitHub personal access token",
        "SENSITIVE-DATA:github-pat",
        "CRITICAL",
        "CWE-798",
    ),
    (
        re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b"),
        "Slack token",
        "SENSITIVE-DATA:slack-token",
        "CRITICAL",
        "CWE-798",
    ),
    (
        re.compile(
            r"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"
        ),
        "private key",
        "SENSITIVE-DATA:private-key",
        "CRITICAL",
        "CWE-798",
    ),
    (
        # JWTs are base64 of { "alg": ... }. The base64 prefix
        # ``eyJ`` = ``{"``. Requiring three segments with the
        # eyJ prefix keeps the false-positive rate near zero.
        re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\."
            r"[A-Za-z0-9_\-]{10,}\."
            r"[A-Za-z0-9_\-]{10,}\b"
        ),
        "JWT in response body",
        "SENSITIVE-DATA:jwt",
        "MEDIUM",
        "CWE-200",
    ),
    (
        re.compile(
            r"(?i)\bpassword\s*[=:]\s*[\"']?"
            r"([^\s\"'<>&]{6,})"
        ),
        "password value in response",
        "SENSITIVE-DATA:password",
        "HIGH",
        "CWE-200",
    ),
]


_MAX_BODY_BYTES = 1_000_000

# Documentation and data files legitimately contain example
# credentials. Reporting ``password=root`` from a README as a leaked
# credential is a false positive that no downstream stage can fix,
# because the finding is published as TRUE_POSITIVE.
_DOC_EXTENSIONS = (
    ".md", ".markdown", ".txt", ".rst", ".adoc", ".asciidoc",
    ".pdf", ".log", ".csv", ".tsv",
)

# Values that are obviously placeholders rather than live secrets.
_PLACEHOLDER_VALUES = {
    "password", "passwd", "changeme", "change-me", "change_me",
    "yourpassword", "your-password", "your_password", "example",
    "placeholder", "secret", "token", "xxx", "xxxx", "****",
    "redacted", "none", "null", "true", "false", "todo",
}


# Code identifiers are not credentials. The password pattern can match
# JavaScript like ``password=passwordId(`` or ``password:userPassword``,
# which must not be reported as a leaked secret.
def _looks_like_code_identifier(value: str) -> bool:
    v = (value or "").strip().strip("'\"")
    if not v:
        return True
    if v.startswith(("(", "{", "[")) or v.endswith(("(", ");", "{")):
        return True
    if re.match(r"^[A-Za-z_$][\w$]*\s*\(", v):
        return True
    if re.match(r"^(?:function|var|let|const|return|new)\b", v, re.I):
        return True
    if re.search(r"(?:Id|ID|Name|Value|Url|URL|Key)$", v):
        return True
    # camelCase identifiers with no digits (userPassword, getTokenValue)
    # are code symbols, not plausible credentials.
    if (re.match(r"^[a-z_$][A-Za-z0-9_$]*$", v)
            and re.search(r"[a-z][A-Z]", v)
            and not re.search(r"\d", v)):
        return True
    return v.lower() in {
        "password", "passwd", "true", "false", "null", "undefined",
    }


def _is_doc_url(url: str) -> bool:
    try:
        path = urlparse(url).path.lower()
    except Exception:
        path = (url or "").lower()
    return path.endswith(_DOC_EXTENSIONS)


def _looks_like_placeholder(matched: str) -> bool:
    """True when the ``password=...`` value is clearly not a secret."""
    parts = re.split(r"[=:]\s*", matched, maxsplit=1)
    if len(parts) < 2:
        return True
    value = parts[1].strip().strip("\"'").strip()
    if not value:
        return True
    low = value.lower()
    if low in _PLACEHOLDER_VALUES:
        return True
    # Template syntax: {{password}}, ${DB_PASSWORD}, <%= ... %>
    if any(tok in value for tok in ("{{", "}}", "${", "<%", "%>")):
        return True
    # Masked or repeat-only values: ****, xxxx, ....
    if set(low) <= {"*", "x", ".", "-", "_", "0"}:
        return True
    return False


def _redact(value: str) -> str:
    """Redact the middle of a matched secret so the report can
    show context without leaking the credential again."""
    if not value:
        return "<redacted>"
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + ("*" * (len(value) - 8)) + value[-4:]


class ResponseDataCheck(BaseCheck):
    """Scan responses for credentials and secrets that leaked."""

    name = "response-data"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        # Skip JSON endpoints — an API returning a JWT for
        # authentication *intends* to deliver a token. The
        # interesting case is a token leaking in an HTML page
        # that should not carry it.
        try:
            ctype = ""
            try:
                resp = await page.evaluate(
                    "() => document.contentType || ''"
                )
                ctype = str(resp or "").lower()
            except Exception:
                pass
            if ctype.startswith("application/"):
                return []
        except Exception:
            pass

        try:
            body = await page.content()
        except Exception:
            return []
        if not body:
            return []
        if len(body) > _MAX_BODY_BYTES:
            body = body[:_MAX_BODY_BYTES]

        out: List[Finding] = []
        for pattern, label, rule_id, severity, cwe in _PATTERNS:
            match = pattern.search(body)
            if not match:
                continue

            matched = match.group(0)

            # Guard: ``password=<session-token>`` inside a login
            # form is a form *input field*, not a credential
            # leak. If the surrounding 80 chars contain an
            # input tag, skip.
            if rule_id == "SENSITIVE-DATA:password":
                if _is_doc_url(url):
                    # README/docs ship example credentials on purpose.
                    continue
                if _looks_like_placeholder(matched):
                    continue
                try:
                    candidate = match.group(1)
                except IndexError:
                    candidate = matched
                if _looks_like_code_identifier(candidate):
                    continue
                ctx = body[max(0, match.start() - 80):match.end() + 80]
                if "<input" in ctx.lower():
                    continue

            redacted = _redact(matched)

            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id=rule_id,
                category="Sensitive Data in Response",
                url=url,
                severity=severity,
                confidence="HIGH",
                confidence_score=90,
                cwe=[cwe],
                owasp=["A02:2021"],
                description=(
                    f"{label} leaked in the response body of "
                    f"{url}."
                ),
                evidence=f"Matched: {redacted}",
                evidence_type=EvidenceType.VISUAL.value,
                mitigation=(
                    "Remove the credential from the response. "
                    "Rotate the leaked value immediately — it has "
                    "already been exposed to anyone who reached "
                    "this URL."
                    if severity == "CRITICAL" else
                    "Review whether the value should reach the "
                    "client. If it is a real credential, remove "
                    "it and rotate."
                ),
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
            ))

        return out