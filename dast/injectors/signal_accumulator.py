"""Live feedback from earlier fields to shape later decisions.

After every field is tested, feed the observed response signals
into an accumulator. The next field's candidate list is adjusted
based on what the scanner has learned so far.

The purpose is to stop wasting attempts on classes that clearly
do not apply. If five fields produced zero HTML reflections, XSS
is not going to work on the sixth. If one field leaked a SQL
error, the target is vulnerable to SQLi and the scanner should
concentrate on SQLi variants for every subsequent field.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .field_classifier import FieldSignal

logger = logging.getLogger(__name__)


@dataclass
class ResponseSignals:
    """Observations from one response, after payload submission."""

    reflected_input: bool = False
    html_escaped: bool = False
    sql_error: bool = False
    nosql_error: bool = False
    template_rendered: bool = False
    timing_anomaly: bool = False
    waf_blocked: bool = False
    server_error: bool = False
    body_differs: bool = False


@dataclass
class SignalAccumulator:
    """Per-scan tracker. One instance per DAST scan."""

    # Counters
    fields_tested: int = 0
    responses_observed: int = 0

    # Signal tallies
    reflections_seen: int = 0
    escaped_seen: int = 0
    sql_errors_seen: int = 0
    nosql_errors_seen: int = 0
    template_renders_seen: int = 0
    waf_blocks_seen: int = 0
    server_errors_seen: int = 0

    # Per-vuln-type confirmed counts. When a vuln type has already
    # been found on this scan, subsequent fields get a boost so the
    # scanner concentrates on the class that is actually vulnerable.
    confirmed_counts: dict[str, int] = field(default_factory=dict)

    # =================================================================
    # Recording
    # =================================================================
    def record_field_tested(self) -> None:
        self.fields_tested += 1

    def record_signals(self, s: ResponseSignals) -> None:
        self.responses_observed += 1
        if s.reflected_input:
            self.reflections_seen += 1
        if s.html_escaped:
            self.escaped_seen += 1
        if s.sql_error:
            self.sql_errors_seen += 1
        if s.nosql_error:
            self.nosql_errors_seen += 1
        if s.template_rendered:
            self.template_renders_seen += 1
        if s.waf_blocked:
            self.waf_blocks_seen += 1
        if s.server_error:
            self.server_errors_seen += 1

    def record_confirmation(self, vuln_type: str) -> None:
        self.confirmed_counts[vuln_type] = (
            self.confirmed_counts.get(vuln_type, 0) + 1
        )

    # =================================================================
    # Adjustment
    # =================================================================
    def adjust(
        self, candidates: list[FieldSignal],
    ) -> list[FieldSignal]:
        """Return candidates with weights adjusted for prior signals."""
        rules: list[tuple[bool, str, int, str]] = [
            # XSS suppression: no reflections in first N fields.
            (
                self.fields_tested >= 5 and self.reflections_seen == 0,
                "xss", -40, "no reflections observed in earlier fields",
            ),
            # XSS suppression: output is HTML-escaped.
            (
                self.escaped_seen >= 3,
                "xss", -30, "output is HTML-escaped",
            ),
            # WAF is actively blocking: boost evasion, reduce
            # everything else so the budget shifts.
            (
                self.waf_blocks_seen >= 2,
                "waf_evasion", 50,
                f"WAF blocked {self.waf_blocks_seen} submissions",
            ),
            # Target leaks SQL errors: boost SQLi across fields.
            (
                self.sql_errors_seen >= 1,
                "sqli", 20, "target leaks SQL error messages",
            ),
            # Target leaks NoSQL errors: boost.
            (
                self.nosql_errors_seen >= 1,
                "nosqli", 25, "target leaks NoSQL error messages",
            ),
            # Template expressions are being evaluated.
            (
                self.template_renders_seen >= 1,
                "ssti", 40, "template expressions render on this target",
            ),
            # Too many 5xx responses: the target is fragile.
            # Suppress destructive payloads to avoid a production
            # incident.
            (
                self.server_errors_seen >= 3,
                "rce", -50, "target unstable, suppressing destructive payloads",
            ),
            (
                self.server_errors_seen >= 3,
                "lfi", -50, "target unstable, suppressing destructive payloads",
            ),
        ]

        by_type = {c.vuln_type: c for c in candidates}
        for condition, vuln, delta, reason in rules:
            if not condition:
                continue
            c = by_type.get(vuln)
            if c is None:
                continue
            c.weight = max(0, min(100, c.weight + delta))
            c.reason = f"{c.reason}; {reason}"

        # Boost vuln types already confirmed on this scan. Once the
        # scanner knows the target is vulnerable to a class, every
        # subsequent field is worth checking for the same class.
        for vuln, count in self.confirmed_counts.items():
            c = by_type.get(vuln)
            if c is None:
                continue
            boost = min(30, 10 * count)
            c.weight = min(100, c.weight + boost)
            c.reason = f"{c.reason}; confirmed {count}x on this scan"

        return [c for c in candidates if c.weight > 0]

    # =================================================================
    # Convenience
    # =================================================================
    def summary(self) -> str:
        return (
            f"fields={self.fields_tested} "
            f"reflections={self.reflections_seen} "
            f"escaped={self.escaped_seen} "
            f"sql_errors={self.sql_errors_seen} "
            f"template={self.template_renders_seen} "
            f"waf_blocks={self.waf_blocks_seen} "
            f"confirmed={dict(self.confirmed_counts)}"
        )