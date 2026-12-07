"""Standard reference URLs for common CWEs.

DAST checks rarely embed reference URLs at finding-creation time,
and SAST runners usually supply only one rule-specific link
(Semgrep metadata, Trivy advisory). The worker merges those with
the URLs from this map so every finding in the PDF and JSON export
ends up with a consistent set of authoritative reading links.

Each CWE lists a small set of URLs, ordered by usefulness:

  1. MITRE CWE definition      — what the weakness is
  2. OWASP Top 10 category     — why it matters in a web context
  3. OWASP Cheat Sheet         — how to fix it (when one exists)

Two or three well-chosen links are more useful than a wall of
tabs. To extend, add a new CWE key with the same structure; the
merge logic in ``references_for_cwes`` deduplicates across CWEs
so a finding with multiple CWEs that share a cheat sheet lists it
once.
"""
from __future__ import annotations


_CWE_REFS: dict[str, list[str]] = {

    # =================================================================
    # Injection
    # =================================================================
    "CWE-77": [
        "https://cwe.mitre.org/data/definitions/77.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
    ],
    "CWE-78": [
        "https://cwe.mitre.org/data/definitions/78.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
    ],
    "CWE-79": [
        "https://cwe.mitre.org/data/definitions/79.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ],
    "CWE-89": [
        "https://cwe.mitre.org/data/definitions/89.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ],
    "CWE-90": [
        "https://cwe.mitre.org/data/definitions/90.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],
    "CWE-94": [
        "https://cwe.mitre.org/data/definitions/94.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],
    "CWE-95": [
        "https://cwe.mitre.org/data/definitions/95.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],
    "CWE-98": [
        "https://cwe.mitre.org/data/definitions/98.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],
    "CWE-434": [
        "https://cwe.mitre.org/data/definitions/434.html",
        "https://owasp.org/Top10/A04_2021-Insecure_Design/",
        "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
    ],
    "CWE-502": [
        "https://cwe.mitre.org/data/definitions/502.html",
        "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
    ],
    "CWE-564": [
        "https://cwe.mitre.org/data/definitions/564.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ],
    "CWE-611": [
        "https://cwe.mitre.org/data/definitions/611.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
    ],
    "CWE-917": [
        "https://cwe.mitre.org/data/definitions/917.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],
    "CWE-918": [
        "https://cwe.mitre.org/data/definitions/918.html",
        "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ],
    "CWE-943": [
        "https://cwe.mitre.org/data/definitions/943.html",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ],

    # =================================================================
    # Path traversal / file inclusion
    # =================================================================
    "CWE-22": [
        "https://cwe.mitre.org/data/definitions/22.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
    ],
    "CWE-23": [
        "https://cwe.mitre.org/data/definitions/23.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
    ],
    "CWE-36": [
        "https://cwe.mitre.org/data/definitions/36.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ],
    "CWE-73": [
        "https://cwe.mitre.org/data/definitions/73.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ],

    # =================================================================
    # Authentication / session / access control
    # =================================================================
    "CWE-287": [
        "https://cwe.mitre.org/data/definitions/287.html",
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    ],
    "CWE-306": [
        "https://cwe.mitre.org/data/definitions/306.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ],
    "CWE-352": [
        "https://cwe.mitre.org/data/definitions/352.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    ],

    # =================================================================
    # Cryptographic / transport
    # =================================================================
    "CWE-319": [
        "https://cwe.mitre.org/data/definitions/319.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    ],
    "CWE-326": [
        "https://cwe.mitre.org/data/definitions/326.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ],
    "CWE-327": [
        "https://cwe.mitre.org/data/definitions/327.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ],
    "CWE-328": [
        "https://cwe.mitre.org/data/definitions/328.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ],
    "CWE-330": [
        "https://cwe.mitre.org/data/definitions/330.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ],
    "CWE-338": [
        "https://cwe.mitre.org/data/definitions/338.html",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ],

    # =================================================================
    # Cookie / session token
    # =================================================================
    "CWE-614": [
        "https://cwe.mitre.org/data/definitions/614.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ],
    "CWE-1004": [
        "https://cwe.mitre.org/data/definitions/1004.html",
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ],
    "CWE-1275": [
        "https://cwe.mitre.org/data/definitions/1275.html",
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    ],

    # =================================================================
    # Configuration / information disclosure
    # =================================================================
    "CWE-200": [
        "https://cwe.mitre.org/data/definitions/200.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ],
    "CWE-209": [
        "https://cwe.mitre.org/data/definitions/209.html",
        "https://owasp.org/Top10/A04_2021-Insecure_Design/",
    ],
    "CWE-489": [
        "https://cwe.mitre.org/data/definitions/489.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ],
    "CWE-530": [
        "https://cwe.mitre.org/data/definitions/530.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ],
    "CWE-548": [
        "https://cwe.mitre.org/data/definitions/548.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ],
    "CWE-693": [
        "https://cwe.mitre.org/data/definitions/693.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ],
    "CWE-732": [
        "https://cwe.mitre.org/data/definitions/732.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ],
    "CWE-1021": [
        "https://cwe.mitre.org/data/definitions/1021.html",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
    ],

    # =================================================================
    # Redirect
    # =================================================================
    "CWE-601": [
        "https://cwe.mitre.org/data/definitions/601.html",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ],

    # =================================================================
    # Dependencies / secrets
    # =================================================================
    "CWE-798": [
        "https://cwe.mitre.org/data/definitions/798.html",
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    ],
    "CWE-1104": [
        "https://cwe.mitre.org/data/definitions/1104.html",
        "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    ],
    "CWE-1236": [
        "https://cwe.mitre.org/data/definitions/1236.html",
        "https://owasp.org/www-community/attacks/CSV_Injection",
    ],
}



def references_for_cwes(cwes: list[str] | None) -> list[str]:
    """Return the union of reference URLs for a list of CWEs.

    Deduplicates while preserving first-seen order, so a finding
    with multiple CWEs that share a cheat sheet lists it once. Any
    CWE not in the map is silently skipped — a missing entry means
    "no canned references", not an error.
    """
    if not cwes:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for cwe in cwes:
        key = (cwe or "").strip().upper()
        for url in _CWE_REFS.get(key, []):
            if url in seen:
                continue
            seen.add(url)
            out.append(url)
    return out