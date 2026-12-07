"""CLI adapter for correlation.

Takes two ScanSummary objects (SAST and DAST), runs the shared
CorrelationEngine, marks matched findings, and returns a merged
summary that carries the correlation list.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Optional

from core.models import ScanSummary

from .engine import CorrelationEngine

logger = logging.getLogger(__name__)


class Correlator:
    """Merges SAST and DAST summaries with correlation."""

    def __init__(self, llm_client=None) -> None:
        self.engine = CorrelationEngine(llm_client=llm_client)

    def correlate(
        self,
        sast: Optional[ScanSummary],
        dast: Optional[ScanSummary],
    ) -> ScanSummary:
        if sast is None and dast is None:
            return ScanSummary()

        if sast is None:
            return dast  # type: ignore[return-value]
        if dast is None:
            return sast

        # --- Merge findings into one list ---
        combined_findings = list(sast.findings) + list(dast.findings)

        # --- Run correlation ---
        try:
            matches = self.engine.correlate_findings(combined_findings)
        except Exception as e:
            logger.exception("Correlation engine failed: %s", e)
            matches = []

        logger.info(
            "Correlation: %d SAST + %d DAST → %d correlated pairs",
            len(sast.findings), len(dast.findings), len(matches),
        )

        # --- Mark matched findings ---
        correlation_payload: list[dict] = []
        for i, m in enumerate(matches, 1):
            cid = f"corr-{i}"
            m.primary_finding.correlated = True
            m.primary_finding.correlation_id = cid
            m.secondary_finding.correlated = True
            m.secondary_finding.correlation_id = cid

            correlation_payload.append({
                "id": cid,
                "primary_rule_id": m.primary_finding.rule_id,
                "secondary_rule_id": m.secondary_finding.rule_id,
                "combined_title": m.combined_title,
                "combined_severity": m.combined_severity,
                "combined_description": m.combined_description,
                "combined_mitigation": m.combined_mitigation,
                "confidence_score": m.confidence_score,
                "match_signals": m.match_signals,
            })

        # --- Build merged summary ---
        merged = ScanSummary(
            target=f"{sast.target} | {dast.target}",
            scan_type="COMBINED",
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration_seconds=sast.duration_seconds + dast.duration_seconds,
            files_scanned=sast.files_scanned,
            pages_scanned=dast.pages_scanned,
            scan_truncated=sast.scan_truncated or dast.scan_truncated,
            throttle_detected=dast.throttle_detected,
            llm_provider=(
                f"SAST: {sast.llm_provider}; DAST: {dast.llm_provider}"
            ),
            warnings=list(sast.warnings) + list(dast.warnings),
            findings=combined_findings,
            correlations=correlation_payload,
        )
        merged.recompute_counts()
        return merged
