"""Unified data model shared by SAST, DAST, and correlation.

Every scanner produces ``Finding`` objects. Every report consumes
``ScanSummary`` objects. The correlation engine joins on the
fields defined here.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .enums import (
    Severity,
    Verdict,
    Confidence,
    EvidenceType,
    FindingSource,
)


@dataclass
class Finding:
    """A single security finding.

    SAST, SCA, and SECRET findings populate ``file_path`` and
    ``start_line``. DAST findings populate ``url`` and ``field_name``.
    Both use the same severity, CWE, OWASP, and verdict fields, which
    is what makes correlation possible.
    """

    # --- Identity ----------------------------------------------------
    finding_id: str = ""
    source: str = FindingSource.SAST.value
    rule_id: str = ""
    category: str = ""

    # --- Location (SAST side) ----------------------------------------
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None

    # --- Location (DAST side) ----------------------------------------
    url: Optional[str] = None
    field_name: Optional[str] = None

    # --- Classification ----------------------------------------------
    severity: str = Severity.UNKNOWN.value
    confidence: str = Confidence.UNKNOWN.value
    confidence_score: Optional[int] = None
    cvss_score: Optional[float] = None
    cwe: List[str] = field(default_factory=list)
    owasp: List[str] = field(default_factory=list)

    # Set True for findings whose severity was chosen deliberately
    # by a check author (headers, cookies). reconcile_severity()
    # will not override it.
    severity_locked: bool = False

    # --- Content -----------------------------------------------------
    description: str = ""
    evidence: str = ""
    evidence_type: str = EvidenceType.STATIC.value
    payload: Optional[str] = None
    code_snippet: Optional[str] = None

    # --- Remediation -------------------------------------------------
    impact: str = ""
    mitigation: str = ""
    code_patch: str = ""
    references: List[str] = field(default_factory=list)

    # --- LLM enrichment ----------------------------------------------
    verdict: str = Verdict.UNCERTAIN.value
    reasoning: str = ""

    # --- DAST-specific -----------------------------------------------
    affected_urls: List[str] = field(default_factory=list)
    occurrences: int = 1
    poc_screenshot: Optional[str] = None
    exploitation_steps: List[str] = field(default_factory=list)
    timing_baseline_ms: Optional[int] = None
    timing_payload_ms: Optional[int] = None
    # --- OOB (out-of-band) confirmation -----------------------------
    # Populated by the OOB correlator. ``oob_correlation_id`` is the
    # unique identifier embedded in the injected payload, used to
    # match an incoming callback back to this finding. Do NOT reuse
    # ``correlation_id`` (that field is SAST↔DAST matching).
    oob_correlation_id: Optional[str] = None
    oob_interactions: List[Dict[str, Any]] = field(
        default_factory=list
    )
    # One of "pending", "confirmed", "no_callback", "error", or "".
    oob_poll_status: str = ""

    # --- Dedup / correlation -----------------------------------------
    correlation_id: Optional[str] = None
    related_rule_ids: List[str] = field(default_factory=list)
    correlated: bool = False

    # --- Filtering (pre-triage drops) --------------------------------
    filter_reason: Optional[str] = None

    # --- Transient (not serialized) ----------------------------------
    _patch_was_rejected: bool = False

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        for key in list(d.keys()):
            if key.startswith("_"):
                d.pop(key, None)
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def severity_enum(self) -> Severity:
        return Severity.from_any(self.severity)


@dataclass
class CrawlPage:
    """A page visited by the DAST crawler."""

    url: str
    title: str = ""
    depth: int = 0
    response_time_ms: int = 0
    structure: Dict[str, int] = field(default_factory=dict)


@dataclass
class ScanSummary:
    """Aggregate result of one scan (SAST, DAST, or combined)."""

    target: str = ""
    scan_type: str = ""
    scan_date: str = ""
    duration_seconds: float = 0.0

    # Counts
    total_findings: int = 0
    severity_counts: Dict[str, int] = field(default_factory=dict)
    verdict_counts: Dict[str, int] = field(default_factory=dict)
    source_counts: Dict[str, int] = field(default_factory=dict)

    # Metadata
    files_scanned: int = 0
    pages_scanned: int = 0
    scan_truncated: bool = False
    throttle_detected: bool = False
    llm_provider: str = "none"
    warnings: List[str] = field(default_factory=list)

    # Threshold
    threshold_hit: bool = False

    # Auth state
    authenticated: bool = False
    auth_config_path: str = ""
    pages_requiring_auth: int = 0

    # WAF probe
    waf_probed: bool = False
    waf_detected: bool = False
    waf_name: str = ""

    # --- OOB collaborator state --------------------------------------
    # ``oob_poller_status`` records what actually happened, so the
    # report can distinguish "polled, no callback" from "never polled":
    #   "ok"              polled and every correlation resolved/expired
    #   "no_probes"       collaborator was usable, nothing to poll
    #   "unavailable"     probe failed; OOB disabled for this scan
    #   "failed"          poller raised during the callback check
    #   "not_configured"  OOB disabled in config
    oob_poller_status: str = ""
    oob_configured: bool = False
    oob_confirmed_count: int = 0
    oob_dns_only_count: int = 0
    oob_pending_count: int = 0
    # -----------------------------------------------------------------

    # --- Tech stack detection (NEW) ----------------------------------
    # Populated by DastScanner.scan() when tech detection succeeds.
    # All four are safe defaults so old reports keep working.
    tech_stack_summary: str = ""
    tech_stack_languages: List[str] = field(default_factory=list)
    tech_stack_frameworks: List[str] = field(default_factory=list)
    tech_stack_cms: str = ""
    # -----------------------------------------------------------------

    # Raw count from the runners before dedup or filters
    raw_findings_count: int = 0
    filtered_findings_count: int = 0
    filtered_findings: List[Finding] = field(default_factory=list)

    correlations: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def recompute_counts(self) -> None:
        self.total_findings = len(self.findings)
        self.severity_counts = {}
        self.verdict_counts = {}
        self.source_counts = {}
        for f in self.findings:
            self.severity_counts[f.severity] = (
                self.severity_counts.get(f.severity, 0) + 1
            )
            self.verdict_counts[f.verdict] = (
                self.verdict_counts.get(f.verdict, 0) + 1
            )
            self.source_counts[f.source] = (
                self.source_counts.get(f.source, 0) + 1
            )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        for key in list(d.keys()):
            if key.startswith("_"):
                d.pop(key, None)
        d["findings"] = [f.to_dict() for f in self.findings]
        d["filtered_findings"] = [
            f.to_dict() for f in self.filtered_findings
        ]
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)