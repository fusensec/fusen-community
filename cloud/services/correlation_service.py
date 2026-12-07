"""Cloud-side adapter for the shared correlation engine.

Loads FindingModel rows, converts them to core.models.Finding,
runs the shared engine, then writes Correlation rows and marks
the source findings correlated.

Backward-compatible re-exports of the scoring helpers are kept so
older tests and any external callers keep working.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.models import Finding as CoreFinding
from correlation.engine import CorrelationEngine
from correlation.scoring import (  # noqa: F401  backward-compat re-export
    _cwe_score, _route_score, _field_score, THRESHOLD,
)
from cloud.db.models.correlation import Correlation
from cloud.db.models.finding import Finding as FindingModel

logger = logging.getLogger(__name__)


@dataclass
class CorrelationResult:
    correlations_created: int = 0
    findings_marked: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"correlations={self.correlations_created} "
            f"marked={self.findings_marked} "
            f"errors={len(self.errors)}"
        )


def _to_core(f: FindingModel) -> CoreFinding:
    """Convert a DB model row into the pure dataclass."""
    return CoreFinding(
        finding_id=str(f.id),
        source=f.source or "",
        rule_id=f.rule_id or "",
        category=f.category or "",
        file_path=f.file_path,
        start_line=f.start_line,
        end_line=f.end_line,
        url=f.url,
        field_name=f.field_name,
        severity=f.severity or "UNKNOWN",
        confidence=f.confidence or "UNKNOWN",
        confidence_score=f.confidence_score,
        cvss_score=getattr(f, "cvss_score", None),
        cwe=list(f.cwe or []),
        owasp=list(f.owasp or []),
        description=f.description or "",
        evidence=f.evidence or "",
        evidence_type=f.evidence_type or "static",
        payload=f.payload,
        code_snippet=f.code_snippet,
        impact=f.impact or "",
        mitigation=f.mitigation or "",
        code_patch=f.code_patch or "",
        references=list(f.references or []),
        verdict=f.verdict or "UNCERTAIN",
        reasoning=f.reasoning or "",
        affected_urls=list(f.affected_urls or []),
        occurrences=int(f.occurrences or 1),
        exploitation_steps=list(f.exploitation_steps or []),
        timing_baseline_ms=f.timing_baseline_ms,
        timing_payload_ms=f.timing_payload_ms,
        related_rule_ids=list(f.related_rule_ids or []),
        correlated=bool(f.correlated),
    )


class CorrelationService:
    """Runs correlation on findings already persisted for a scan."""

    def __init__(self, llm_client=None) -> None:
        self.engine = CorrelationEngine(llm_client=llm_client)

    async def correlate_scan(
        self, db: AsyncSession, scan_id: UUID,
    ) -> CorrelationResult:
        result = CorrelationResult()

        rows = list(
            (await db.execute(
                select(FindingModel).where(FindingModel.scan_id == scan_id)
            )).scalars().all()
        )
        if not rows:
            logger.info("Correlation: scan %s has no findings", scan_id)
            return result

        # Keep a map from core Finding identity to the DB row so we
        # can update the right rows when a match is produced.
        db_by_id: dict[str, FindingModel] = {str(r.id): r for r in rows}
        core_findings = [_to_core(r) for r in rows]

        try:
            matches = self.engine.correlate_findings(core_findings)
        except Exception as e:
            logger.exception("Correlation engine failed: %s", e)
            result.errors.append(str(e))
            return result

        logger.info(
            "Correlation: scan %s had %d SAST / %d DAST candidates → %d matches",
            scan_id,
            len([f for f in core_findings if (f.source or "").upper() in
                 ("SAST", "SCA", "SECRET")]),
            len([f for f in core_findings if (f.source or "").upper() == "DAST"]),
            len(matches),
        )

        for m in matches:
            try:
                primary_id = m.primary_finding.finding_id
                secondary_id = m.secondary_finding.finding_id
                primary_row = db_by_id.get(primary_id)
                secondary_row = db_by_id.get(secondary_id)
                if not primary_row or not secondary_row:
                    continue

                corr = Correlation(
                    scan_id=scan_id,
                    primary_finding_id=primary_row.id,
                    secondary_finding_id=secondary_row.id,
                    combined_title=m.combined_title,
                    combined_severity=m.combined_severity,
                    combined_description=m.combined_description,
                    combined_mitigation=m.combined_mitigation,
                    confidence_score=m.confidence_score,
                    match_signals=m.match_signals,
                )
                db.add(corr)
                await db.flush()

                await db.execute(
                    update(FindingModel)
                    .where(FindingModel.id.in_([
                        primary_row.id, secondary_row.id,
                    ]))
                    .values(correlated=True, correlation_id=corr.id)
                )
                result.correlations_created += 1
                result.findings_marked += 2

                logger.info(
                    "Correlation: %s <-> %s (score=%d, signals=%s)",
                    primary_row.rule_id, secondary_row.rule_id,
                    m.confidence_score, list(m.match_signals.keys()),
                )
            except Exception as e:
                logger.exception("Correlation write failed: %s", e)
                result.errors.append(str(e))

        await db.commit()
        return result
