"""Evidence-based confirmation for every dynamic attack type.

Reflection guard
----------------
Every DAST payload is crafted so the strings it looks for are inside
the payload itself (``computeMetadata``, ``root:x:0:0:``,
``<script>alert``, ``$where``, ``O:8:"``, ...). Any target that
reflects user input into the response — as login error pages, search
result pages, and open-redirect pages all do — places those markers
in the response even though no server-side execution happened.

``_reflects_payload()`` detects this in one step: if the full payload
(or its URL-encoded, URL-decoded, or HTML-escaped form) appears in
the response, the confirmation is unambiguously reflection and is
dropped. The 2026-11-12 testfire scan surfaced this in the SSRF
confirmer (a metadata-marker pattern matched on a reflected open-redirect
URL); the same failure mode applies to XXE, CRLF, header injection,
HPP, prototype pollution, JWT-none, mass assignment, and GraphQL
introspection.

Patterns that match strings the payload does not contain
(``MongoError``, ``SQL syntax``, ``uid=\\d+``, ``/etc/passwd``
content, ``ClassNotFoundException``, ...) are safe from reflection
because the payload cannot supply them. Those still fire normally.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional


# ====================================================================
# Result type
# ====================================================================
@dataclass
class BooleanResult:
    """Signals from a boolean-blind SQLi probe."""
    true_len: int
    false_len: int
    true_body: str
    false_body: str


@dataclass
class ConfirmationResult:
    confirmed: bool
    evidence: str
    confidence: int
    evidence_type: str   # "timing" | "visual" | "static" | "oob"
    pending: bool = False


# ====================================================================
# Boolean SQLi thresholds
# ====================================================================
_BOOLEAN_MAX_DIFF_BYTES = 50_000
_BOOLEAN_MIN_BODY_BYTES = 500
_BOOLEAN_MIN_DIFF_PCT = 0.10
_BOOLEAN_MIN_DIFF_BYTES = 100


# ====================================================================
# Reflection guard
# ====================================================================
def _reflects_payload(payload: str, response: str) -> bool:
    """Return True if ``payload`` appears in ``response``.

    Checks the raw form, the URL-encoded form, the URL-decoded form,
    and the HTML-escaped form. If any matches, the response is
    echoing the attacker's input — not evidence of server-side
    execution. Any confirmation based on ``response`` in that case
    is a false positive.

    The function is deterministic and cheap; callers can safely
    invoke it at the top of every confirmer without worrying about
    cost.
    """
    if not payload or not response:
        return False
    if payload in response:
        return True
    try:
        from urllib.parse import unquote, quote
        from html import escape

        decoded = unquote(payload)
        if decoded and decoded != payload and decoded in response:
            return True

        encoded = quote(payload, safe="")
        if encoded and encoded != payload and encoded in response:
            return True

        html_esc = escape(payload, quote=False)
        if html_esc and html_esc != payload and html_esc in response:
            return True
    except Exception:
        pass
    return False


# ====================================================================
# SSRF shape helper
# ====================================================================
def _is_real_metadata_fetch(description: str, body: str) -> bool:
    """Return True only when ``body`` has the shape of a real
    metadata fetch, not a reflected URL.

    Real metadata responses have structural markers that cannot
    appear naturally in an HTML page that happens to echo a URL:

      * GCP: JSON with ``"instance"``, ``"project"``,
        ``"serviceAccounts"``, or ``"token_type"`` keys.
      * AWS: plaintext with ``ami-id:``, ``instance-id:``, or
        ``security-credentials/`` as key-value pairs.
      * Azure: JSON with ``"compute"`` or ``"network"`` keys.

    A reflected URL contains the string marker but none of the
    surrounding structure. This is what distinguishes the two.

    Non-metadata SSRF classes (Redis INFO, SSH banner, FTP banner,
    MySQL handshake, memcached) are shape-self-evident: they start
    with a protocol-specific prefix and are not HTML pages. Assume
    real.
    """
    if not body:
        return False

    desc_lower = (description or "").lower()

    if "gcp" in desc_lower:
        for key in (
            '"instance"', '"project"', '"serviceAccounts"',
            '"token_type"', '"attributes"',
        ):
            if key in body:
                return True
        return False

    if "aws" in desc_lower:
        for key in (
            "ami-id:", "instance-id:", "security-credentials/",
            "iam/security-credentials",
        ):
            if key in body:
                return True
        return False

    if "azure" in desc_lower:
        for key in ('"compute"', '"network"', '"vmId"', '"location"'):
            if key in body:
                return True
        return False

    return True


# ====================================================================
# Confirmer
# ====================================================================
class FindingConfirmer:
    """Stateless confirmation engine. Holds only config thresholds."""

    def __init__(self, config) -> None:
        self.config = config
        self._dispatch: dict[
            str,
            Callable[..., ConfirmationResult],
        ] = {
            "sqli": self._confirm_sqli,
            "nosqli": self._confirm_nosqli,
            "xss": self._confirm_xss,
            "ssti": self._confirm_ssti,
            "rce": self._confirm_rce,
            "lfi": self._confirm_lfi,
            "xpath": self._confirm_xpath,
            "ldap": self._confirm_ldap,
            "ssrf": self._confirm_ssrf,
            "open_redirect": self._confirm_open_redirect,
            "xxe": self._confirm_xxe,
            "crlf": self._confirm_crlf,
            "header_injection": self._confirm_header_injection,
            "host_header": self._confirm_host_header,
            "hpp": self._confirm_hpp,
            "csv_injection": self._confirm_csv_injection,
            "prototype_pollution": self._confirm_prototype_pollution,
            "deserialization": self._confirm_deserialization,
            "jwt_none": self._confirm_jwt_none,
            "mass_assignment": self._confirm_mass_assignment,
            "graphql_introspection": self._confirm_graphql_introspection,
            "log4shell": self._confirm_log4shell,
            "blind_xxe": self._confirm_oob,
            "blind_ssrf": self._confirm_oob,
            "blind_rce": self._confirm_oob,
            "blind_sqli": self._confirm_oob,
        }

    def is_confirmed_timing(
        self, baseline_ms: int, payload_ms: int, is_slow_baseline: bool,
    ) -> tuple:
        delta = payload_ms - baseline_ms
        ratio = payload_ms / baseline_ms if baseline_ms > 0 else payload_ms

        cfg = self.config
        required_delta = (
            max(cfg.timing_min_delta_ms, baseline_ms * 0.5)
            if is_slow_baseline else cfg.timing_min_delta_ms
        )
        pass_abs = (
            payload_ms >= cfg.timing_min_absolute_ms
            or (is_slow_baseline and delta >= cfg.timing_min_delta_ms)
        )
        pass_delta = delta >= required_delta
        pass_ratio = (
            baseline_ms < 1000 or ratio >= cfg.timing_min_ratio
        )
        if pass_abs and pass_delta and pass_ratio:
            return (
                True,
                delta,
                f"baseline {baseline_ms}ms -> payload {payload_ms}ms "
                f"(delta {delta}ms, ratio {ratio:.2f}x)",
            )
        return (
            False,
            delta,
            f"delta {delta}ms (need {required_delta}ms)",
        )

    def confirm(
        self,
        vuln_type: str,
        payload: str,
        response: str,
        baseline: str,
        elapsed_ms: int,
        baseline_ms: int,
        boolean_result: Optional[BooleanResult] = None,
        xss_triggered: bool = False,
    ) -> ConfirmationResult:
        fn = self._dispatch.get(vuln_type)
        if fn is None:
            return ConfirmationResult(
                False, f"No confirmer for {vuln_type}", 0, "static",
            )

        is_slow = baseline_ms > self.config.slow_baseline_threshold_ms

        if vuln_type == "sqli":
            return fn(payload, response, baseline,
                      elapsed_ms, baseline_ms, is_slow, boolean_result)
        if vuln_type in ("rce", "ssrf"):
            return fn(payload, response, baseline,
                      elapsed_ms, baseline_ms, is_slow)
        if vuln_type == "xss":
            return fn(response, baseline, xss_triggered)
        if vuln_type == "ssti":
            return fn(payload, response, baseline)
        if vuln_type.startswith("blind_"):
            return fn(payload, response, baseline)
        # All other confirmers receive payload so they can apply the
        # reflection guard.
        return fn(payload, response, baseline)

    def _confirm_oob(
        self, payload: str, response: str, baseline: str,
    ) -> ConfirmationResult:
        return ConfirmationResult(
            confirmed=False,
            evidence=(
                "Awaiting out-of-band callback. Payload was "
                "submitted; no callback observed yet."
            ),
            confidence=0,
            evidence_type="oob",
            pending=True,
        )

    def _confirm_sqli(
        self, payload, response, baseline, elapsed_ms, baseline_ms,
        is_slow, boolean_result,
    ) -> ConfirmationResult:
        """SQLi signatures are DB error messages the payload does
        not contain. Reflection cannot trigger them, so no guard
        is applied at the top."""
        patterns = [
            (re.compile(r"SQL syntax.*MySQL", re.IGNORECASE),
             "MySQL syntax error"),
            (re.compile(r"PostgreSQL.*ERROR", re.IGNORECASE),
             "PostgreSQL error"),
            (re.compile(r"ORA-\d{5}"), "Oracle error code"),
            (re.compile(
                r"Microsoft OLE DB Provider for SQL Server",
                re.IGNORECASE,
            ), "MSSQL OLE DB error"),
            (re.compile(r"Unclosed quotation mark", re.IGNORECASE),
             "MSSQL quote error"),
            (re.compile(r"SQLite\/JDBCDriver", re.IGNORECASE),
             "SQLite error"),
            (re.compile(
                r"quoted string not properly terminated",
                re.IGNORECASE,
            ), "Oracle quote error"),
            (re.compile(
                r"You have an error in your SQL syntax",
                re.IGNORECASE,
            ), "Generic SQL error"),
            (re.compile(
                r"SQLException|SQL error|database error",
                re.IGNORECASE,
            ), "Generic database error"),
            (re.compile(r"syntax error at or near", re.IGNORECASE),
             "PostgreSQL syntax error"),
            (re.compile(
                r"sqlalchemy\.exc|sqlalchemy\.orm|"
                r"sqlalchemy\.engine",
                re.IGNORECASE,
            ), "SQLAlchemy error"),
            (re.compile(
                r"sqlite3\.OperationalError|"
                r"sqlite3\.ProgrammingError|"
                r"sqlite3\.DatabaseError|"
                r"sqlite3\.IntegrityError",
                re.IGNORECASE,
            ), "SQLite error"),
            (re.compile(
                r"\bOperationalError\b|"
                r"\bProgrammingError\b|"
                r"\bIntegrityError\b|"
                r"\bDatabaseError\b",
                re.IGNORECASE,
            ), "Database error (Python)"),
            (re.compile(
                r"no such column|no such table|no such function",
                re.IGNORECASE,
            ), "SQLite missing object"),
            (re.compile(
                r"unrecognized token|near \".*\": syntax error|"
                r"unterminated quoted string|"
                r"incomplete input",
                re.IGNORECASE,
            ), "SQL parser error"),
            (re.compile(
                r"psycopg2\.|asyncpg\.|pymysql\.|"
                r"mysql\.connector\.",
                re.IGNORECASE,
            ), "Python DB driver error"),
            (re.compile(
                r"duckdb\.|duckdb\.parser|"
                r"ParserException|Binder Error",
                re.IGNORECASE,
            ), "DuckDB error"),
            (re.compile(
                r"Traceback \(most recent call last\).*"
                r"(sql|execute|query)",
                re.IGNORECASE | re.DOTALL,
            ), "Python SQL traceback"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"SQL error: {desc}", 95, "visual",
                )

        if boolean_result:
            result = self._confirm_boolean_sqli(boolean_result)
            if result.confirmed:
                return result
            if result.confidence == 0 and "size" in result.evidence:
                return result

        if re.search(
            r"SLEEP|BENCHMARK|WAITFOR\s+DELAY|pg_sleep",
            payload, re.IGNORECASE,
        ):
            ok, delta, reason = self.is_confirmed_timing(
                baseline_ms, elapsed_ms, is_slow,
            )
            if ok:
                return ConfirmationResult(
                    True, f"Time-based SQLi: {reason}", 87, "timing",
                )

        return ConfirmationResult(False, "No SQLi evidence", 0, "static")

    @staticmethod
    def _confirm_boolean_sqli(
        boolean_result: BooleanResult,
    ) -> ConfirmationResult:
        true_len = boolean_result.true_len
        false_len = boolean_result.false_len
        max_len = max(true_len, false_len)
        min_len = min(true_len, false_len)
        diff = abs(true_len - false_len)
        pct = diff / max_len if max_len > 0 else 0.0

        if max_len > _BOOLEAN_MAX_DIFF_BYTES:
            return ConfirmationResult(
                False,
                f"Boolean responses differ too much in size "
                f"({min_len}b vs {max_len}b); likely different pages",
                0, "static",
            )
        if min_len < _BOOLEAN_MIN_BODY_BYTES:
            return ConfirmationResult(
                False,
                f"One boolean response too small ({min_len}b)",
                0, "static",
            )
        if boolean_result.true_body == boolean_result.false_body:
            return ConfirmationResult(
                False, "Boolean responses are identical", 0, "static",
            )
        if (
            pct > _BOOLEAN_MIN_DIFF_PCT
            and diff > _BOOLEAN_MIN_DIFF_BYTES
        ):
            return ConfirmationResult(
                True,
                f"Boolean-based SQLi: TRUE={true_len}b, "
                f"FALSE={false_len}b (diff {diff}b / {pct * 100:.1f}%)",
                88, "visual",
            )
        return ConfirmationResult(
            False,
            f"Boolean response diff too small ({diff}b)",
            0, "static",
        )

    @staticmethod
    def _confirm_nosqli(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Mongo error messages are safe (payload does not contain
        them). The ``$where`` operator name was removed from the
        pattern set — it appears in every NoSQL payload, so a
        reflected JSON body always matched it and produced a
        HIGH-confidence false positive."""
        patterns = [
            (re.compile(r"MongoError|MongoServerError", re.IGNORECASE),
             "MongoDB error message"),
            (re.compile(r"failed to parse|invalid operator", re.IGNORECASE),
             "MongoDB parser error"),
            (re.compile(r"CastError|BSONTypeError", re.IGNORECASE),
             "Mongoose cast error"),
            (re.compile(r"Cannot apply \$", re.IGNORECASE),
             "Mongo operator error"),
            (re.compile(
                r"no such (field|column|operator)", re.IGNORECASE,
            ), "Mongo operator missing"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"NoSQL error: {desc}", 90, "visual",
                )
        return ConfirmationResult(
            False, "No NoSQL evidence", 0, "static",
        )

    @staticmethod
    def _confirm_xss(
        response, baseline, xss_triggered,
    ) -> ConfirmationResult:
        """XSS is the one attack class where reflection IS the
        finding. The primary signal is ``xss_triggered`` (a unique
        marker dialog fired in the browser). The reflection patterns
        below fire only when the payload appears UNESCAPED in the
        response — that is reflected XSS, a real vulnerability, not
        a false positive from input echo."""
        if xss_triggered:
            return ConfirmationResult(
                True,
                "XSS confirmed via DOM execution "
                "(unique marker alert fired)",
                98, "visual",
            )
        patterns = [
            (re.compile(r"<script[^>]*>[^<]*alert", re.IGNORECASE),
             "Script tag injection"),
            (re.compile(
                r"on(error|load|mouseover|focus)\s*=\s*[^>]*alert",
                re.IGNORECASE,
            ), "Event handler injection"),
            (re.compile(r"javascript:alert", re.IGNORECASE),
             "javascript: URI injection"),
            (re.compile(r"<svg[^>]*onload\s*=", re.IGNORECASE),
             "SVG onload injection"),
            (re.compile(r"<img[^>]*onerror\s*=", re.IGNORECASE),
             "IMG onerror injection"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True,
                    f"Executable XSS (reflection): {desc}",
                    80, "visual",
                )
        return ConfirmationResult(
            False, "Reflected but not executed", 0, "static",
        )

    @staticmethod
    def _confirm_ssti(
        payload: str, response: str, baseline: str,
    ) -> ConfirmationResult:
        clean_payload = re.sub(r"\\\(|\\\)|\\\*", "", payload).strip()

        if (
            clean_payload
            and clean_payload in response
            and clean_payload not in baseline
        ):
            return ConfirmationResult(
                False, "Payload reflected, not evaluated", 0, "static",
            )

        introspection_markers = (
            "SECRET_KEY",
            "SQLALCHEMY_DATABASE_URI",
            "self.__init__",
            "<class '",
            "app.config",
            "settings.SECRET",
        )

        arithmetic_markers = [
            ("49", "7*7"),
            ("7777777", "7*'7'"),
            ("7*7", "7*7"),
        ]

        for marker, expr in arithmetic_markers:
            if marker in response and marker not in baseline:
                for secondary in introspection_markers:
                    if (
                        secondary in response
                        and secondary not in baseline
                    ):
                        return ConfirmationResult(
                            True,
                            f"Template evaluation confirmed: "
                            f"{expr} -> {marker}; "
                            f"introspection returned {secondary}",
                            95, "visual",
                        )
                continue

        for marker in introspection_markers:
            if marker in response and marker not in baseline:
                return ConfirmationResult(
                    True,
                    f"Template introspection: {marker}",
                    88, "visual",
                )

        return ConfirmationResult(False, "No SSTI evidence", 0, "static")

    def _confirm_rce(
        self, payload, response, baseline, elapsed_ms, baseline_ms,
        is_slow,
    ) -> ConfirmationResult:
        """Command output patterns (uid=, /etc/passwd content) are
        safe from reflection — the payload does not contain them."""
        patterns = [
            (re.compile(r"uid=\d+\([^)]+\)\s+gid=\d+"),
             "Linux id command output"),
            (re.compile(r"root:x:0:0:"), "/etc/passwd content"),
            (re.compile(r"Microsoft Windows \[Version"),
             "Windows systeminfo output"),
            (re.compile(r"Directory of [A-Z]:\\", re.IGNORECASE),
             "Windows dir command output"),
            (re.compile(r"total \d+\s+drwx"), "Linux ls -la output"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"Command output: {desc}", 95, "visual",
                )
        if re.search(
            r"ping|sleep|timeout|waitfor", payload, re.IGNORECASE,
        ):
            ok, delta, reason = self.is_confirmed_timing(
                baseline_ms, elapsed_ms, is_slow,
            )
            if ok:
                return ConfirmationResult(
                    True, f"Time-based RCE: {reason}", 82, "timing",
                )
        return ConfirmationResult(False, "No RCE evidence", 0, "static")

    @staticmethod
    def _confirm_lfi(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """File-content patterns (root:x:0:0:, [boot loader]) are
        safe from reflection — no LFI payload contains them. Guard
        added defensively for future payload changes."""
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "LFI payload reflected verbatim — "
                "no file content extracted",
                0, "static",
            )
        patterns = [
            (re.compile(r"root:x:0:0:"), "/etc/passwd content"),
            (re.compile(r"\[boot loader\]", re.IGNORECASE),
             "boot.ini content"),
            (re.compile(r"\[fonts\]", re.IGNORECASE),
             "win.ini content"),
            (re.compile(r"<\?php\s"), "PHP source disclosure"),
            (re.compile(r"\[extensions\]", re.IGNORECASE),
             "win.ini extensions section"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"File disclosure: {desc}", 95, "visual",
                )
        return ConfirmationResult(False, "No LFI evidence", 0, "static")

    @staticmethod
    def _confirm_xpath(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False, "XPath payload reflected", 0, "static",
            )
        patterns = [
            (re.compile(r"XPathException|XPath syntax error",
                        re.IGNORECASE),
             "XPath syntax error"),
            (re.compile(r"Invalid XPath expression", re.IGNORECASE),
             "Invalid XPath expression"),
            (re.compile(r"SimpleXPathException", re.IGNORECASE),
             "SimpleXPath exception"),
            (re.compile(r"javax\.xml\.xpath", re.IGNORECASE),
             "Java XPath exception"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"XPath error: {desc}", 88, "visual",
                )
        return ConfirmationResult(
            False, "No XPath evidence", 0, "static",
        )

    @staticmethod
    def _confirm_ldap(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False, "LDAP payload reflected", 0, "static",
            )
        patterns = [
            (re.compile(r"LDAPException|LDAP error", re.IGNORECASE),
             "LDAP error message"),
            (re.compile(r"invalid DN syntax", re.IGNORECASE),
             "Invalid DN syntax"),
            (re.compile(r"javax\.naming\.directory", re.IGNORECASE),
             "Java LDAP exception"),
            (re.compile(r"ldap_search.*failed", re.IGNORECASE),
             "ldap_search failure"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"LDAP error: {desc}", 85, "visual",
                )
        return ConfirmationResult(
            False, "No LDAP evidence", 0, "static",
        )

    def _confirm_ssrf(
        self, payload, response, baseline, elapsed_ms, baseline_ms,
        is_slow,
    ) -> ConfirmationResult:
        """See the previous version's docstring for the full
        rationale. Two guards: payload reflection (verbatim or
        URL-decoded) and response-shape for metadata fetches."""
        if payload and payload in response:
            return ConfirmationResult(
                False,
                "SSRF payload reflected verbatim in response — "
                "not evidence of server-side fetch",
                0, "static",
            )
        try:
            from urllib.parse import unquote
            decoded_payload = unquote(payload)
            if decoded_payload and decoded_payload in response:
                return ConfirmationResult(
                    False,
                    "SSRF payload reflected (decoded) in response — "
                    "not evidence of server-side fetch",
                    0, "static",
                )
        except Exception:
            pass

        patterns = [
            (re.compile(
                r"ami-id|instance-id|security-credentials",
                re.IGNORECASE,
            ), "AWS metadata response"),
            (re.compile(
                r"computeMetadata|service-accounts",
                re.IGNORECASE,
            ), "GCP metadata response"),
            (re.compile(
                r"redis_version|connected_clients",
                re.IGNORECASE,
            ), "Redis INFO response"),
            (re.compile(r"SSH-2\.0-", re.IGNORECASE), "SSH banner"),
            (re.compile(r"220.*FTP", re.IGNORECASE), "FTP banner"),
            (re.compile(
                r"mysql_native_password", re.IGNORECASE,
            ), "MySQL handshake"),
            (re.compile(
                r"STAT pid=\d+", re.IGNORECASE,
            ), "memcached stats response"),
        ]
        for p, desc in patterns:
            if not p.search(response):
                continue
            if p.search(baseline):
                continue
            if _is_real_metadata_fetch(desc, response):
                return ConfirmationResult(
                    True, f"SSRF: {desc}", 92, "visual",
                )
            # A marker whose surrounding shape is not a real metadata
            # response is only a reflected marker, not a server-side
            # fetch. Never confirm on that basis.
            return ConfirmationResult(
                False,
                f"SSRF: {desc} marker present but response shape does "
                f"not match a real metadata fetch — reflected marker "
                f"is not confirmation",
                0,
                "static",
            )

        if re.search(
            r"169\.254\.169\.254|127\.0\.0\.1|localhost|"
            r"192\.168\.|10\.\d+\.|::1|0177|2130706433",
            payload, re.IGNORECASE,
        ):
            ok, delta, reason = self.is_confirmed_timing(
                baseline_ms, elapsed_ms, is_slow,
            )
            if ok:
                return ConfirmationResult(
                    True, f"SSRF time-based: {reason}", 75, "timing",
                )
        return ConfirmationResult(
            False, "No SSRF evidence", 0, "static",
        )

    @staticmethod
    def _confirm_open_redirect(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Confirm an open redirect from an actual redirect target only.

        The payload embeds the configured test host (see the redirect
        check that builds ``https://<test-host>/`` targets), so a body
        that merely echoes that host is reflection, not a redirect. A
        match is accepted only in a redirect-target context — final
        URL, ``Location`` header, meta refresh, or JS location
        assignment — and only when the baseline did not already carry
        that target.
        """
        from urllib.parse import urlparse

        def _host(value: str) -> str:
            if not value:
                return ""
            text = str(value).strip().replace("\\", "/")
            # Normalise obfuscated forms (``https:/x``, ``https:////x``)
            # without damaging an already well-formed ``https://x``.
            text = re.sub(
                r"^([A-Za-z][A-Za-z0-9+.-]*:)/{1,}", r"\1//", text,
                count=1,
            )
            if text.startswith("//"):
                text = "http:" + text
            try:
                host = urlparse(text).hostname
            except Exception:
                host = ""
            if not host and re.fullmatch(
                r"[A-Za-z0-9.-]+(?::\d+)?", text,
            ):
                host = text.split(":", 1)[0]
            return (host or "").lower().rstrip(".")

        payload_host = _host(payload)
        if not payload_host:
            return ConfirmationResult(
                False, "No parseable test host in redirect payload",
                0, "static",
            )

        baseline_host = _host(baseline)
        url_re = re.compile(
            r"(?:https?:)?//[A-Za-z0-9.-]+(?::\d+)?[^\s'\"<>]*",
            re.IGNORECASE,
        )
        redirect_kw = re.compile(
            r"location|redirect|refresh|final[_\s-]?url|url\s*=",
            re.IGNORECASE,
        )

        def _redirect_targets(text: str) -> list[tuple]:
            targets: list[tuple] = []
            for match in url_re.finditer(text or ""):
                preceding = (text or "")[
                    max(0, match.start() - 80):match.start()
                ]
                if not redirect_kw.search(preceding):
                    continue
                host = _host(match.group(0))
                if host:
                    targets.append((host, match.group(0)))
            return targets

        baseline_hosts = {
            host for host, _ in _redirect_targets(baseline or "")
        }
        for host, url in _redirect_targets(response or ""):
            if host == baseline_host or host in baseline_hosts:
                continue
            if (
                host != payload_host
                and not host.endswith("." + payload_host)
            ):
                continue
            return ConfirmationResult(
                True,
                f"Open redirect: redirect target '{url}' host '{host}' "
                f"matches the injected test host (baseline host: "
                f"{baseline_host or 'n/a'})",
                90,
                "visual",
            )

        # Some callers pass the captured final URL itself as ``response``.
        final_host = _host(response)
        if (
            final_host
            and (
                final_host == payload_host
                or final_host.endswith("." + payload_host)
            )
            and final_host != baseline_host
            and final_host not in baseline_hosts
        ):
            return ConfirmationResult(
                True,
                f"Open redirect: final URL host '{final_host}' matches "
                f"the injected test host",
                90,
                "visual",
            )

        return ConfirmationResult(
            False, "No open redirect evidence", 0, "static",
        )

    @staticmethod
    def _confirm_xxe(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """File-read and metadata patterns are safe from reflection:
        the payload does not contain ``root:x:0:0:`` or ``ami-id``.

        The previous ``DOCTYPE.*ENTITY`` pattern was removed entirely
        — it matched the raw DOCTYPE declaration, which is exactly
        what a reflected XML request body contains. A real XXE
        response shows the *expanded entity content* (file contents
        or metadata JSON), never the DOCTYPE. That pattern produced
        reflection false positives at 85% confidence and could never
        produce a true positive.
        """
        safe_patterns = [
            (re.compile(r"root:x:0:0:"),
             "file read (/etc/passwd)", 92),
            (re.compile(r"ami-id|instance-id", re.IGNORECASE),
             "AWS metadata", 92),
            # A hardened parser rejecting the DTD is the opposite of a
            # vulnerability; never treat that as positive confirmation.
        ]
        for p, desc, conf in safe_patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"XXE: {desc}", conf, "visual",
                )
        return ConfirmationResult(False, "No XXE evidence", 0, "static")

    @staticmethod
    def _confirm_crlf(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Defensive guard. The CRLF check module handles the
        header-vs-body distinction itself and does not call this
        confirmer, but the guard prevents a future caller from
        producing a reflection FP."""
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "CRLF payload reflected — not evidence of a real "
                "response-splitting injection",
                0, "static",
            )
        patterns = [
            (re.compile(r"Injected-Header\s*:\s*1", re.IGNORECASE),
             "Injected header reflected"),
            (re.compile(r"<html>injected</html>", re.IGNORECASE),
             "Injected HTML body"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"CRLF injection: {desc}", 90, "visual",
                )
        return ConfirmationResult(False, "No CRLF evidence", 0, "static")

    @staticmethod
    def _confirm_header_injection(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "Header-injection payload reflected — the email "
                "was not necessarily sent with the injected header",
                0, "static",
            )
        patterns = [
            (re.compile(r"Bcc:attacker", re.IGNORECASE),
             "Injected Bcc header accepted"),
            (re.compile(r"Subject:injected", re.IGNORECASE),
             "Injected Subject header accepted"),
            (re.compile(
                r"X-Injected-Email-Header", re.IGNORECASE,
            ), "Injected email header"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"Header injection: {desc}", 85, "visual",
                )
        return ConfirmationResult(
            False, "No header injection evidence", 0, "static",
        )

    @staticmethod
    def _confirm_host_header(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Reflection guard is not applied here. The check patterns
        already require the injected host in a security-relevant
        HTML context (``<link rel="canonical" href="...">`` etc.),
        which is stricter than a plain substring check. Host header
        injection is one of the classes where a reflection in the
        right context IS the vulnerability.

        Dead code path: host_header is check-layer, handled by
        ``HostHeaderCheck``. Kept for parity.
        """
        patterns = [
            (re.compile(
                r'<link[^>]+rel=["\']canonical["\'][^>]+'
                r'href=["\']https?://evil\.example\.com',
                re.IGNORECASE,
            ), "Injected host in canonical URL"),
            (re.compile(
                r'<form[^>]+action=["\']https?://evil\.example\.com',
                re.IGNORECASE,
            ), "Injected host in form action"),
            (re.compile(
                r'<a[^>]+href=["\']https?://evil\.example\.com',
                re.IGNORECASE,
            ), "Injected host in link"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True,
                    f"Host header injection: {desc}",
                    80,
                    "visual",
                )
        return ConfirmationResult(
            False, "No host header injection evidence", 0, "static",
        )

    @staticmethod
    def _confirm_hpp(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "HPP payload reflected — no evidence of duplicate-"
                "parameter resolution",
                0, "static",
            )
        if "evil" in response and "evil" not in baseline:
            return ConfirmationResult(
                True, "Duplicate parameter accepted (last wins)",
                65, "static",
            )
        return ConfirmationResult(False, "No HPP evidence", 0, "static")

    @staticmethod
    def _confirm_csv_injection(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Reflection guard intentionally NOT applied.

        CSV formula injection is confirmed when the formula is
        *stored unmodified*. On a form that echoes the submitted
        value back (as many admin UIs do), the reflected formula is
        exactly the signal that the storage layer did not escape it.
        A guard would eliminate every true positive.

        The 55 confidence floor keeps noisy cases out of the main
        findings list via the 70-threshold gate in the dynamic
        tester.
        """
        for marker in ("=1+1", "+1+1", "@SUM(1+1)", "=cmd|"):
            if marker in response and marker not in baseline:
                return ConfirmationResult(
                    True,
                    f"CSV formula stored unmodified: {marker} "
                    f"(confirmed when exported)",
                    55, "static",
                )
        return ConfirmationResult(
            False, "No CSV formula evidence", 0, "static",
        )

    @staticmethod
    def _confirm_log4shell(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """In-band Log4Shell evidence.

        A JNDI lookup against loopback normally produces a log message
        or an exception containing jndi/log4j/ldap/rmi terms that the
        baseline response does not have. A response *difference alone*
        is too weak — WAFs and error pages vary for unrelated reasons —
        so it is deliberately not treated as confirmation.
        """
        low = (response or "").lower()
        base = (baseline or "").lower()
        markers = ("jndi:", "log4j", "jndilookup", "ldap:", "rmi://")
        hits = [m for m in markers if m in low and m not in base]
        if hits:
            return ConfirmationResult(
                True,
                f"Log4j/JNDI processing surfaced in response: "
                f"{', '.join(hits)}",
                60, "static",
            )
        return ConfirmationResult(
            False, "No in-band Log4Shell evidence", 0, "static",
        )

    @staticmethod
    def _confirm_prototype_pollution(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "Prototype-pollution payload reflected — no evidence "
                "that the polluted property was set on an object",
                0, "static",
            )
        patterns = [
            (re.compile(r"polluted", re.IGNORECASE),
             "Polluted property echoed"),
            (re.compile(
                r"TypeError.*prototype|Cannot set property",
                re.IGNORECASE,
            ), "Prototype-related exception"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"Prototype pollution: {desc}", 65, "static",
                )
        return ConfirmationResult(
            False, "No prototype pollution evidence", 0, "static",
        )

    @staticmethod
    def _confirm_deserialization(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Deserializer exceptions are safe (payload does not
        contain them). The ``O:N:"`` pattern was removed — every
        PHP serialized payload starts with that shape, so reflection
        always matched. Real deserialization errors surface as
        exceptions (``unserialize error``, ``InvalidClassException``,
        ``UnpicklingError``, ...) which are covered below."""
        patterns = [
            (re.compile(
                r"unserialize\(\)|unserialize error|"
                r"SerializationException|"
                r"java\.io\.InvalidClassException|"
                r"pickle\.UnpicklingError|"
                r"ClassNotFoundException|"
                r"__PHP_Incomplete_Class",
                re.IGNORECASE,
            ), "Deserialization error"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"Deserialization: {desc}", 80, "visual",
                )
        return ConfirmationResult(
            False, "No deserialization evidence", 0, "static",
        )

    @staticmethod
    def _confirm_jwt_none(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "JWT payload reflected — no evidence that the "
                "none-algorithm token was accepted",
                0, "static",
            )
        for marker in ("admin", "is_admin", "role"):
            if marker in response and marker not in baseline:
                return ConfirmationResult(
                    True,
                    "JWT none-algorithm token accepted; response "
                    "contains privilege markers",
                    75, "static",
                )
        return ConfirmationResult(
            False, "No JWT none evidence", 0, "static",
        )

    @staticmethod
    def _confirm_mass_assignment(
        payload, response, baseline,
    ) -> ConfirmationResult:
        """Reflection guard not applied. The payload is a minimal
        JSON body (``{"is_admin": true}``); a real mass-assignment
        response echoes the elevated field alongside other user
        record fields, so ``payload in response`` would false-drop
        the valid case. Accepting the small FP risk in exchange for
        not losing real findings."""
        for marker in (
            '"is_admin": true', '"role": "admin"',
            '"verified": true', '"plan": "enterprise"',
            'is_admin=true', 'role=admin',
        ):
            if marker in response and marker not in baseline:
                return ConfirmationResult(
                    True,
                    f"Mass assignment: submitted {marker}, "
                    f"response echoed it",
                    80, "visual",
                )
        return ConfirmationResult(
            False, "No mass assignment evidence", 0, "static",
        )

    @staticmethod
    def _confirm_graphql_introspection(
        payload, response, baseline,
    ) -> ConfirmationResult:
        if _reflects_payload(payload, response):
            return ConfirmationResult(
                False,
                "GraphQL query reflected — no evidence that "
                "introspection returned the schema",
                0, "static",
            )
        patterns = [
            (re.compile(r'"__schema"|"__type"', re.IGNORECASE),
             "GraphQL schema returned"),
            (re.compile(r'"types"\s*:\s*\[', re.IGNORECASE),
             "GraphQL types listed"),
            (re.compile(r'"fields"\s*:\s*\[', re.IGNORECASE),
             "GraphQL fields listed"),
        ]
        for p, desc in patterns:
            if p.search(response) and not p.search(baseline):
                return ConfirmationResult(
                    True, f"GraphQL introspection: {desc}",
                    80, "visual",
                )
        return ConfirmationResult(
            False, "No GraphQL introspection evidence", 0, "static",
        )