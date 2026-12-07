"""Registry of every attack type the DAST scanner runs.

Centralizes the metadata that used to be scattered across
``dynamic_tester.py`` helpers: CWE, OWASP category, default
severity, default mitigation, and the layer this attack runs in
(check vs. injector).

Adding a new attack type:

  1. Add an entry here (CWE, OWASP, severity, mitigation, layer).
  2. Add payloads in ``payloads.py``.
  3. Add a confirmation method in ``confirmer.py``.
  4. Add a check file in ``checks/`` if layer == "check", or a
     field classifier pattern if layer in ("injector", "both").

Layer semantics
---------------
``"injector"``  The attack runs from the per-field injector loop.
                 It is dispatched only when a form field's name
                 and type match a classifier pattern.
``"check"``     The attack runs from the per-page check loop. It
                 has its own module under ``dast/checks/`` and
                 receives the crawled page and its response.
``"both"``      Fireable from either layer. The classifier will
                 return it for suitable fields, and a check file
                 will also run it per page. Used for attacks that
                 have distinct field-scoped and page-scoped
                 variants (open redirect via form field vs. via
                 query parameter).

OOB flag
--------
``requires_oob=True`` marks a type whose confirmation depends on
an out-of-band callback from the target to a collaborator server.
The ``DynamicTester`` and the API walkers must generate a
correlation ID and register it with the ``OOBCorrelator`` before
sending the payload. The scanner's poller resolves the finding
after the injection phase completes. In-band confirmation is not
attempted for these types; the ``FindingConfirmer._confirm_oob``
stub returns a pending result so the finding is emitted but not
marked ``TRUE_POSITIVE`` until the poller runs.

The four ``blind_*`` types below are the only OOB types. Log4Shell
also has an OOB variant but is not marked ``requires_oob`` because
it has both an in-band path (probable, medium confidence) and an
OOB path (confirmed, high confidence) selected at runtime by the
log4shell check itself.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VulnType:
    """Immutable descriptor for one attack class."""
    key: str
    label: str
    cwe: str
    owasp: str
    default_severity: str
    default_mitigation: str
    layer: str = "injector"       # "injector" | "check" | "both"
    requires_xml_body: bool = False
    requires_json_body: bool = False
    is_destructive: bool = False
    requires_oob: bool = False


REGISTRY: dict[str, VulnType] = {

    # =================================================================
    # Injector-only: dispatched from the per-field loop
    # =================================================================
    "sqli": VulnType(
        key="sqli",
        label="SQL Injection",
        cwe="CWE-89",
        owasp="A03:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Use parameterized queries. Never concatenate or "
            "interpolate user input into SQL."
        ),
        layer="injector",
    ),
    "nosqli": VulnType(
        key="nosqli",
        label="NoSQL Injection",
        cwe="CWE-943",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Reject object and array values where scalars are "
            "expected. Cast query inputs to strings before use."
        ),
        layer="injector",
    ),
    "xss": VulnType(
        key="xss",
        label="Cross-Site Scripting",
        cwe="CWE-79",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Encode all output contextually, prefer textContent over "
            "innerHTML, and enforce a strict Content-Security-Policy."
        ),
        layer="injector",
    ),
    "ssti": VulnType(
        key="ssti",
        label="Server-Side Template Injection",
        cwe="CWE-1336",
        owasp="A03:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Never pass user input as a template. Use static templates "
            "with data passed as variables, and enable template-engine "
            "sandboxing."
        ),
        layer="injector",
    ),
    "rce": VulnType(
        key="rce",
        label="Remote Code Execution",
        cwe="CWE-94",
        owasp="A03:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Never pass user input to system calls or eval. Use "
            "argument-list process APIs (subprocess.run with a list, "
            "ProcessBuilder) instead of shell strings."
        ),
        layer="injector",
        is_destructive=True,
    ),
    "lfi": VulnType(
        key="lfi",
        label="Local File Inclusion",
        cwe="CWE-98",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Validate paths against an allowlist. Resolve against a "
            "fixed base directory and reject any path that escapes it."
        ),
        layer="injector",
        is_destructive=True,
    ),
    "xpath": VulnType(
        key="xpath",
        label="XPath Injection",
        cwe="CWE-643",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Use parameterized XPath queries with variables. Never "
            "concatenate user input into XPath expressions."
        ),
        layer="injector",
    ),
    "ldap": VulnType(
        key="ldap",
        label="LDAP Injection",
        cwe="CWE-90",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Escape LDAP special characters ()(|*&\\=<>~!) in user "
            "input, and use parameterized LDAP queries where supported."
        ),
        layer="injector",
    ),
    "ssrf": VulnType(
        key="ssrf",
        label="Server-Side Request Forgery",
        cwe="CWE-918",
        owasp="A10:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Validate destination URLs against an allowlist. Block "
            "RFC1918, loopback, and cloud metadata IP ranges."
        ),
        layer="injector",
    ),
    "xxe": VulnType(
        key="xxe",
        label="XML External Entity Injection",
        cwe="CWE-611",
        owasp="A04:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Disable external entity resolution in all XML parsers. "
            "Prefer a hardened parser that rejects DTDs entirely."
        ),
        layer="injector",
        requires_xml_body=True,
    ),
    "header_injection": VulnType(
        key="header_injection",
        label="Email Header Injection",
        cwe="CWE-93",
        owasp="A03:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Strip CR/LF from any input that becomes part of an email "
            "header. Use a mail library that validates headers."
        ),
        layer="injector",
    ),
    "hpp": VulnType(
        key="hpp",
        label="HTTP Parameter Pollution",
        cwe="CWE-235",
        owasp="A03:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Reject requests with duplicate parameter names, or "
            "define and enforce a clear precedence rule."
        ),
        layer="injector",
    ),

    # =================================================================
    # Both: page-level check exists, and suitable fields also get
    # tested by the injector loop
    # =================================================================
    "open_redirect": VulnType(
        key="open_redirect",
        label="Open Redirect",
        cwe="CWE-601",
        owasp="A01:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Validate redirect targets against an allowlist of "
            "trusted hosts or paths."
        ),
        layer="both",
    ),

    # =================================================================
    # Check-only: page-scoped attacks, one module per type under
    # dast/checks/. The injector loop never dispatches these.
    # =================================================================
    "host_header": VulnType(
        key="host_header",
        label="Host Header Injection",
        cwe="CWE-20",
        owasp="A03:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Validate the Host header against a configured allowlist. "
            "Never use the Host header value to build URLs sent to "
            "the user."
        ),
        layer="check",
    ),
    "crlf": VulnType(
        key="crlf",
        label="CRLF Injection / Response Splitting",
        cwe="CWE-93",
        owasp="A03:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Strip CR (\\r) and LF (\\n) characters from any input "
            "that reaches an HTTP header. Use framework header APIs "
            "that reject newlines automatically."
        ),
        layer="check",
    ),
    "graphql_introspection": VulnType(
        key="graphql_introspection",
        label="GraphQL Introspection Enabled",
        cwe="CWE-200",
        owasp="A01:2021",
        default_severity="LOW",
        default_mitigation=(
            "Disable introspection in production. Restrict the "
            "schema to authenticated consumers."
        ),
        layer="check",
        requires_json_body=True,
    ),
    "jwt_none": VulnType(
        key="jwt_none",
        label="JWT None Algorithm",
        cwe="CWE-347",
        owasp="A02:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Reject the 'none' algorithm explicitly. Pin the "
            "expected algorithm on the server side; never trust "
            "the alg header."
        ),
        layer="check",
    ),
    "deserialization": VulnType(
        key="deserialization",
        label="Insecure Deserialization",
        cwe="CWE-502",
        owasp="A08:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Never deserialize untrusted input with a type-aware "
            "serializer. Use JSON or protobuf, or enforce a strict "
            "type allowlist with integrity verification."
        ),
        layer="check",
    ),
    "mass_assignment": VulnType(
        key="mass_assignment",
        label="Mass Assignment",
        cwe="CWE-915",
        owasp="A01:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Explicitly allow-list the fields a client may set. "
            "Never bind request bodies to models directly."
        ),
        layer="check",
        requires_json_body=True,
    ),
    "csv_injection": VulnType(
        key="csv_injection",
        label="CSV Formula Injection",
        cwe="CWE-1236",
        owasp="A03:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Prefix any field starting with =, +, -, or @ with a "
            "single quote when exporting to CSV. Sanitize all "
            "user-controlled values on export."
        ),
        layer="check",
    ),
    "prototype_pollution": VulnType(
        key="prototype_pollution",
        label="Prototype Pollution",
        cwe="CWE-1321",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Reject __proto__, constructor, and prototype keys in "
            "user input. Use Object.create(null) or a Map for "
            "user-controlled dictionaries."
        ),
        layer="check",
    ),
    "log4shell": VulnType(
        key="log4shell",
        label="JNDI / Log4Shell Injection",
        cwe="CWE-502",
        owasp="A08:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Upgrade Log4j to a patched version, disable JNDI lookups "
            "(log4j2.formatMsgNoLookups=true), and never log "
            "untrusted input without sanitization."
        ),
        layer="check",
    ),

    # =================================================================
    # Blind (OOB-confirmed) classes
    #
    # These have no in-band signal. The scanner generates an OOB
    # correlation ID, injects a payload that reaches the collaborator,
    # and defers the verdict to the poller that runs after the
    # injection phase. All four are check-layer because they need
    # the page context (form field names, URL parameters, XML bodies)
    # to build the OOB payload.
    # =================================================================
    "blind_xxe": VulnType(
        key="blind_xxe",
        label="Blind XXE",
        cwe="CWE-611",
        owasp="A04:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Disable external entity resolution in all XML parsers. "
            "Prefer a hardened parser that rejects DTDs entirely."
        ),
        layer="check",
        requires_xml_body=True,
        requires_oob=True,
    ),
    "blind_ssrf": VulnType(
        key="blind_ssrf",
        label="Blind SSRF",
        cwe="CWE-918",
        owasp="A10:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Validate destination URLs against an allowlist. Block "
            "RFC1918, loopback, and cloud metadata IP ranges."
        ),
        layer="check",
        requires_oob=True,
    ),
    "blind_rce": VulnType(
        key="blind_rce",
        label="Blind RCE",
        cwe="CWE-94",
        owasp="A03:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Never pass user input to system calls or eval. Use "
            "argument-list process APIs instead of shell strings."
        ),
        layer="check",
        is_destructive=True,
        requires_oob=True,
    ),
    "blind_sqli": VulnType(
        key="blind_sqli",
        label="Blind SQL Injection",
        cwe="CWE-89",
        owasp="A03:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Use parameterized queries. Never concatenate or "
            "interpolate user input into SQL."
        ),
        layer="check",
        requires_oob=True,
    ),

    # =================================================================
    # Previously unwired checks and the missingattacks priority classes.
    #
    # Giving these real registry entries (instead of falling through to
    # get()'s UNKNOWN placeholder) is what lets their findings carry the
    # right CWE/OWASP/severity once the checks are registered in the
    # scanner pipeline.
    # =================================================================
    "clickjacking": VulnType(
        key="clickjacking",
        label="Clickjacking (Confirmed Frameability)",
        cwe="CWE-1021",
        owasp="A01:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Send X-Frame-Options: DENY (or a CSP frame-ancestors "
            "directive) on every frameable response."
        ),
        layer="check",
    ),
    "path_bypass": VulnType(
        key="path_bypass",
        label="Authorization Bypass via Path Normalization",
        cwe="CWE-639",
        owasp="A01:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Normalize paths once, before both routing and authorization, "
            "and reject encoded traversal, matrix parameters, and path "
            "suffix variants at the edge."
        ),
        layer="check",
    ),
    "password_reset_poisoning": VulnType(
        key="password_reset_poisoning",
        label="Password Reset Link Poisoning",
        cwe="CWE-640",
        owasp="A07:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Build reset URLs from a server-side configured base URL; "
            "never use the request Host header."
        ),
        layer="check",
    ),
    "request_smuggling": VulnType(
        key="request_smuggling",
        label="HTTP Request Smuggling",
        cwe="CWE-444",
        owasp="A05:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Ensure the front-end and back-end agree on request framing. "
            "Reject requests with both Content-Length and Transfer-Encoding, "
            "normalize conflicting headers, and disable HTTP/2 downgrade "
            "CL/TE ambiguity."
        ),
        layer="check",
    ),
    "cache_poisoning": VulnType(
        key="cache_poisoning",
        label="Web Cache Poisoning / Deception",
        cwe="CWE-349",
        owasp="A05:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Include every header that influences the response in the cache "
            "key, strip unkeyed headers at the edge, and do not cache "
            "authenticated content served under static-looking extensions."
        ),
        layer="check",
    ),
    "file_upload": VulnType(
        key="file_upload",
        label="Unrestricted File Upload",
        cwe="CWE-434",
        owasp="A04:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Enforce an extension allowlist, verify content type and magic "
            "bytes, store uploads outside the web root with generated names, "
            "and serve them from a separate origin."
        ),
        layer="check",
    ),
    "jwt_alg_confusion": VulnType(
        key="jwt_alg_confusion",
        label="JWT Algorithm Confusion (RS256 to HS256)",
        cwe="CWE-347",
        owasp="A02:2021",
        default_severity="CRITICAL",
        default_mitigation=(
            "Pin the expected signing algorithm server-side. Never derive "
            "the HMAC secret from the public key, and validate kid/jku/x5u "
            "against a strict allowlist."
        ),
        layer="check",
    ),
    "oauth_misconfig": VulnType(
        key="oauth_misconfig",
        label="OAuth 2.0 / OIDC Misconfiguration",
        cwe="CWE-862",
        owasp="A01:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Require and validate state/nonce, use an exact redirect_uri "
            "allowlist, prefer the authorization code flow with PKCE, and "
            "reject implicit flow responses."
        ),
        layer="check",
    ),
    "websocket_cswsh": VulnType(
        key="websocket_cswsh",
        label="Cross-Site WebSocket Hijacking",
        cwe="CWE-346",
        owasp="A01:2021",
        default_severity="MEDIUM",
        default_mitigation=(
            "Validate the Origin header on the WebSocket handshake, require "
            "an unguessable CSRF token, and authorize each message."
        ),
        layer="check",
    ),
    "idor": VulnType(
        key="idor",
        label="Insecure Direct Object Reference",
        cwe="CWE-639",
        owasp="A01:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Authorize every object access against the current user instead "
            "of trusting client-supplied identifiers."
        ),
        layer="check",
    ),
    "api_version_downgrade": VulnType(
        key="api_version_downgrade",
        label="API Version Downgrade",
        cwe="CWE-862",
        owasp="A01:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Apply the same authentication and authorization policy to every "
            "API version, including unversioned and internal paths."
        ),
        layer="check",
    ),
    "hidden_param": VulnType(
        key="hidden_param",
        label="Hidden / Undocumented Request Parameter",
        cwe="CWE-20", owasp="A03:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Remove or authorize undocumented parameters, and validate "
            "every input against an explicit allowlist."
        ),
        layer="check",
    ),

    # ---- DVWA full-menu coverage + high-value gaps ---------------
    "rate_limit": VulnType(
        key="rate_limit",
        label="Missing Rate Limiting / Account Lockout",
        cwe="CWE-799", owasp="A07:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Enforce per-account and per-IP rate limits with progressive "
            "delay or lockout on authentication endpoints."
        ),
        layer="check",
    ),
    "captcha_bypass": VulnType(
        key="captcha_bypass",
        label="CAPTCHA Bypass",
        cwe="CWE-804", owasp="A07:2021", default_severity="HIGH",
        default_mitigation=(
            "Validate CAPTCHA server-side, bind it to the session, and "
            "invalidate it after use."
        ),
        layer="check",
    ),
    "weak_session": VulnType(
        key="weak_session",
        label="Weak / Predictable Session Identifier",
        cwe="CWE-330", owasp="A02:2021", default_severity="HIGH",
        default_mitigation=(
            "Generate session IDs with a cryptographically secure RNG, "
            "at least 128 bits long, and rotate them on authentication."
        ),
        layer="check",
    ),
    "session_fixation": VulnType(
        key="session_fixation",
        label="Session Fixation",
        cwe="CWE-384", owasp="A07:2021", default_severity="HIGH",
        default_mitigation=(
            "Issue a new session ID after login and reject session IDs "
            "supplied in URLs or request parameters."
        ),
        layer="check",
    ),
    "dom_xss": VulnType(
        key="dom_xss",
        label="DOM-Based Cross-Site Scripting",
        cwe="CWE-79", owasp="A03:2021", default_severity="HIGH",
        default_mitigation=(
            "Avoid passing URL-derived data into DOM sinks; use "
            "textContent and context-aware encoding."
        ),
        layer="check",
    ),
    "stored_xss": VulnType(
        key="stored_xss",
        label="Stored Cross-Site Scripting",
        cwe="CWE-79", owasp="A03:2021", default_severity="HIGH",
        default_mitigation=(
            "Encode all user-controlled data on output and sanitize "
            "stored HTML with an allowlist."
        ),
        layer="check",
    ),
    "default_credentials": VulnType(
        key="default_credentials",
        label="Default / Weak Credentials",
        cwe="CWE-1392", owasp="A07:2021", default_severity="HIGH",
        default_mitigation=(
            "Disable default accounts, force a password change on first "
            "login, and enforce strong unique passwords with rate limiting."
        ),
        layer="check",
    ),
    "csp_bypass": VulnType(
        key="csp_bypass",
        label="Weak Content-Security-Policy",
        cwe="CWE-693", owasp="A05:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Remove 'unsafe-inline'/'unsafe-eval' and wildcards, and set "
            "object-src 'none' and base-uri 'none'."
        ),
        layer="check",
    ),
    "client_validation": VulnType(
        key="client_validation",
        label="Client-Side-Only Validation",
        cwe="CWE-602", owasp="A04:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Repeat every validation check on the server; never trust "
            "HTML5 or JavaScript validation as a security control."
        ),
        layer="check",
    ),
    "blind_sqli_inband": VulnType(
        key="blind_sqli_inband",
        label="Blind SQL Injection (in-band)",
        cwe="CWE-89", owasp="A03:2021", default_severity="HIGH",
        default_mitigation=(
            "Use parameterized queries for all SQL statements."
        ),
        layer="check",
    ),
    "tls_config": VulnType(
        key="tls_config",
        label="Weak TLS Configuration",
        cwe="CWE-295", owasp="A02:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Disable TLS < 1.2 and weak ciphers, and keep certificates "
            "valid and matching the served hostname."
        ),
        layer="check",
    ),
    # OWASP LLM Top 10 (2025) — testable black-box subset
    "llm01_prompt_injection": VulnType(
        key="llm01_prompt_injection",
        label="LLM01: Prompt Injection",
        cwe="CWE-1427", owasp="LLM01:2025", default_severity="HIGH",
        default_mitigation=(
            "Enforce instruction hierarchy, treat model input as untrusted, "
            "validate outputs, and isolate privileged tool access."
        ),
        layer="check",
    ),
    "llm02_sensitive_disclosure": VulnType(
        key="llm02_sensitive_disclosure",
        label="LLM02: Sensitive Information Disclosure",
        cwe="CWE-200", owasp="LLM02:2025", default_severity="HIGH",
        default_mitigation=(
            "Keep secrets out of model context, filter responses, and "
            "apply least-privilege data access."
        ),
        layer="check",
    ),
    "llm05_improper_output": VulnType(
        key="llm05_improper_output",
        label="LLM05: Improper Output Handling",
        cwe="CWE-79", owasp="LLM05:2025", default_severity="MEDIUM",
        default_mitigation=(
            "Treat model output as untrusted: encode it for the output "
            "context and validate before use in SQL, shell, or HTML."
        ),
        layer="check",
    ),
    "llm06_excessive_agency": VulnType(
        key="llm06_excessive_agency",
        label="LLM06: Excessive Agency",
        cwe="CWE-862", owasp="LLM06:2025", default_severity="MEDIUM",
        default_mitigation=(
            "Require human approval for high-impact tool calls and grant "
            "the model only the minimum permissions it needs."
        ),
        layer="check",
    ),
    "llm07_system_prompt_leak": VulnType(
        key="llm07_system_prompt_leak",
        label="LLM07: System Prompt Leakage",
        cwe="CWE-200", owasp="LLM07:2025", default_severity="MEDIUM",
        default_mitigation=(
            "Do not place secrets in system prompts and add explicit "
            "instructions against revealing them."
        ),
        layer="check",
    ),
    "llm08_vector_weakness": VulnType(
        key="llm08_vector_weakness",
        label="LLM08: Vector and Embedding Weaknesses",
        cwe="CWE-668", owasp="LLM08:2025", default_severity="MEDIUM",
        default_mitigation=(
            "Enforce per-tenant access control on vector stores and "
            "validate retrieved content before adding it to context."
        ),
        layer="check",
    ),
    "llm10_unbounded_consumption": VulnType(
        key="llm10_unbounded_consumption",
        label="LLM10: Unbounded Consumption",
        cwe="CWE-770", owasp="LLM10:2025", default_severity="LOW",
        default_mitigation=(
            "Cap input/output size, rate-limit requests, and set per-user "
            "token and cost budgets."
        ),
        layer="check",
    ),
    "pqc_tls": VulnType(
        key="pqc_tls",
        label="Post-Quantum TLS Readiness",
        cwe="CWE-327", owasp="A02:2021", default_severity="INFO",
        default_mitigation=(
            "Plan migration to hybrid/ML-KEM key exchange "
            "(e.g. X25519MLKEM768) and ML-DSA/SLH-DSA certificates. "
            "Treat this as a crypto-inventory item, not an exploitable flaw."
        ),
        layer="check",
    ),
    "http_methods": VulnType(
        key="http_methods",
        label="Dangerous HTTP Methods Enabled",
        cwe="CWE-650", owasp="A05:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Allow only the HTTP methods each endpoint needs and reject "
            "method-override headers."
        ),
        layer="check",
    ),
    "race_condition": VulnType(
        key="race_condition",
        label="Race Condition / Repeated State Change",
        cwe="CWE-362", owasp="A04:2021", default_severity="MEDIUM",
        default_mitigation=(
            "Make state-changing operations atomic with idempotency "
            "keys or server-side transaction locking."
        ),
        layer="check",
    ),

    "blind_xss": VulnType(
        key="blind_xss",
        label="Blind XSS (Out-of-Band)",
        cwe="CWE-79",
        owasp="A03:2021",
        default_severity="HIGH",
        default_mitigation=(
            "Contextually encode all output, including values written to "
            "logs, admin panels, and support consoles. Enforce a strict CSP."
        ),
        layer="check",
        requires_oob=True,
    ),
}


def get(key: str) -> VulnType:
    """Return the descriptor, or a safe UNKNOWN placeholder."""
    if key in REGISTRY:
        return REGISTRY[key]
    return VulnType(
        key=key,
        label=key.upper(),
        cwe="CWE-200",
        owasp="A01:2021",
        default_severity="MEDIUM",
        default_mitigation="Follow OWASP best practices.",
        layer="injector",
    )


def layer_of(key: str) -> str:
    """Return the layer for ``key``: 'injector', 'check', or 'both'."""
    return get(key).layer


def is_injector_layer(key: str) -> bool:
    return layer_of(key) in ("injector", "both")


def is_check_layer(key: str) -> bool:
    return layer_of(key) in ("check", "both")


def requires_oob(key: str) -> bool:
    """Return True if this attack class depends on an OOB callback."""
    return get(key).requires_oob