"""Sanity-check LLM mitigation text against the finding's CWE.

The LLM occasionally produces mitigation text that belongs to a
different vulnerability class:

  * SSRF findings (CWE-918) whose remediation mentions
    "cmd.Parameters.AddWithValue" or "parameterized query" - that
    is SQL injection remediation, not SSRF remediation.

  * XSS findings (CWE-79) whose remediation mentions
    "cmd.Parameters.AddWithValue" - again a SQL API.

  * SQLi findings (CWE-89) whose remediation mentions
    "htmlspecialchars" or "Content-Security-Policy" - that is XSS
    remediation.

When the mismatch is detected, the mitigation is replaced with a
canned recommendation for the finding's CWE. This is preferable to
shipping misleading guidance that a reader might follow and thereby
fail to fix the real issue.

The check is intentionally conservative: it fires only when a
strong signal from another vulnerability class appears. It does
not attempt to validate the quality of the LLM's text in general.
"""
from __future__ import annotations

from typing import Dict, Tuple

from core.models import Finding


# ====================================================================
# Signals that indicate the mitigation belongs to a different
# vulnerability class. Keys are the finding's CWEs. Values are the
# substrings that, if present in the mitigation text, indicate the
# text is talking about something else.
# ====================================================================
_MISMATCH_SIGNALS: Dict[str, Tuple[str, ...]] = {
    "CWE-918": (
        "addwithvalue",
        "cmd.parameters",
        "parameterized query",
        "prepared statement",
        "sql injection",
    ),
    "CWE-79": (
        "addwithvalue",
        "cmd.parameters",
        "sql injection",
        "parameterized query",
    ),
    "CWE-89": (
        "addwithvalue",  # C# API, not appropriate for PHP or most languages
        "cross-site scripting",
        "htmlspecialchars",
        "content-security-policy",
    ),
    "CWE-352": (
        "addwithvalue",
        "sql injection",
        "parameterized query",
    ),
    "CWE-601": (
        "addwithvalue",
        "sql injection",
        "parameterized query",
    ),
    "CWE-22": (
        "addwithvalue",
    ),
    "CWE-23": (
        "addwithvalue",
    ),
    "CWE-98": (
        "addwithvalue",
    ),
}


# ====================================================================
# Canned replacement mitigation, keyed by CWE.
# ====================================================================
_CANNED_MITIGATION: Dict[str, str] = {
    "CWE-918": (
        "Validate and allowlist destination URLs before the server "
        "makes the request. Block RFC1918 and cloud metadata IPs "
        "(169.254.169.254, 100.100.100.200, metadata.google.internal). "
        "Disable automatic redirects, or re-validate the destination "
        "after every hop. Prefer a dedicated HTTP client that does "
        "not follow redirects by default."
    ),
    "CWE-79": (
        "Encode all untrusted output with htmlspecialchars($var, "
        "ENT_QUOTES, 'UTF-8') or an equivalent context-aware encoder. "
        "Do not build HTML by string concatenation with untrusted "
        "input. Enforce a strict Content-Security-Policy and avoid "
        "innerHTML / document.write for untrusted data."
    ),
    "CWE-89": (
        "Use parameterized queries. For PHP, prefer PDO with bound "
        "parameters: "
        "$stmt = $conn->prepare('SELECT ... WHERE x = :x'); "
        "$stmt->bindParam(':x', $value); $stmt->execute();. "
        "Never concatenate or interpolate user input into SQL."
    ),
    "CWE-352": (
        "Issue a per-session CSRF token, embed it in every "
        "state-changing form, and verify it server-side before "
        "processing. Set SameSite=Strict on session cookies."
    ),
    "CWE-601": (
        "Validate redirect targets against an allowlist of trusted "
        "hostnames or paths. Reject absolute URLs and protocol- "
        "relative URLs unless explicitly permitted."
    ),
    "CWE-22": (
        "Resolve the user-supplied path against a fixed base "
        "directory with realpath() and verify the resolved path "
        "remains inside the base. Reject any path containing '..', "
        "null bytes, or absolute prefixes."
    ),
    "CWE-23": (
        "Resolve the user-supplied path against a fixed base "
        "directory and reject traversal sequences ('..', '\\\\', "
        "encoded variants). Use basename() with an allowlist of "
        "permitted filenames."
    ),
    "CWE-98": (
        "Do not pass user input to include/require. Map the input "
        "through an allowlist of known plugin or template identifiers."
    ),
}


# ====================================================================
# Public API
# ====================================================================
def sanitize_mitigation(mitigation: str, finding: Finding) -> str:
    """Return mitigation text with obvious mismatches replaced.

    If the mitigation mentions a concept from a different
    vulnerability class (e.g. SQL binding for an SSRF finding),
    return a canned recommendation for the finding's CWE. Otherwise
    return the mitigation unchanged.
    """
    if not mitigation:
        return _replacement_for(finding)

    low = mitigation.lower()
    for cwe in finding.cwe or []:
        signals = _MISMATCH_SIGNALS.get(cwe, ())
        if any(sig in low for sig in signals):
            return _replacement_for(finding)
    return mitigation


def _replacement_for(finding: Finding) -> str:
    for cwe in finding.cwe or []:
        if cwe in _CANNED_MITIGATION:
            return _CANNED_MITIGATION[cwe]
    return (
        "Apply the defense appropriate to this vulnerability class. "
        "Refer to the OWASP Top 10 guidance for the finding's CWE."
    )