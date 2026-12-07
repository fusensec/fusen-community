"""Correlation engine — matches SAST findings with DAST findings.

Pure logic. No DB. No file system. No network unless an LLM client
is supplied, and even then only for ambiguous pairs.

Usage:
    engine = CorrelationEngine(llm_client=None)
    matches = engine.correlate_findings(all_findings)
"""
from __future__ import annotations

import json
import logging
from typing import Optional

from core.models import Finding

from . import scoring
from .models import CorrelationMatch

logger = logging.getLogger(__name__)


_SAST_SOURCES = {"SAST", "SCA", "SECRET"}
_DAST_SOURCES = {"DAST"}


class CorrelationEngine:
    """Matches findings pairwise within a list.

    The engine is stateful only for caching LLM verdicts, which is
    optional. Safe to reuse across many scans.
    """

    def __init__(self, llm_client=None) -> None:
        self.llm = llm_client

    # ----------------------------------------------------------------
    def correlate_findings(
        self, findings: list[Finding],
    ) -> list[CorrelationMatch]:
        """Return all matched pairs. Each DAST finding is used at most
        once (greedy assignment by highest score)."""
        sast = [f for f in findings if (f.source or "").upper() in _SAST_SOURCES]
        dast = [f for f in findings if (f.source or "").upper() in _DAST_SOURCES]

        if not sast or not dast:
            return []

        used_dast: set[str] = set()
        matches: list[CorrelationMatch] = []

        for s_find in sast:
            best = None
            best_score = 0
            best_signals: dict = {}

            for d_find in dast:
                fid = self._fid(d_find)
                if fid in used_dast:
                    continue
                score, signals = self._score(s_find, d_find)
                if score > best_score:
                    best_score = score
                    best = d_find
                    best_signals = signals

            if best is None or best_score < scoring.THRESHOLD:
                continue

            matches.append(CorrelationMatch(
                primary_finding=s_find,
                secondary_finding=best,
                combined_title=scoring.clean_rule_name(
                    s_find.rule_id or best.rule_id or "Correlated finding",
                ),
                combined_severity=scoring.max_severity(
                    s_find.severity, best.severity,
                ),
                combined_description=scoring.combine_descriptions(s_find, best),
                combined_mitigation=scoring.combine_mitigations(s_find, best),
                confidence_score=best_score,
                match_signals=best_signals,
            ))
            used_dast.add(self._fid(best))

        return matches

    # ----------------------------------------------------------------
    def _score(self, s: Finding, d: Finding) -> tuple[int, dict]:
        score = 0
        signals: dict = {}

        for fn in (scoring.cwe_score, scoring.route_score, scoring.field_score):
            pts, sig = fn(s, d)
            if pts:
                score += pts
                signals.update(sig)

        if scoring.LLM_LOWER <= score < scoring.LLM_UPPER:
            llm_pts, llm_reason = self._llm_verify(s, d)
            if llm_pts:
                score += llm_pts
                signals["llm_verdict"] = llm_reason

        return score, signals

    def _llm_verify(self, s: Finding, d: Finding) -> tuple[int, str]:
        if not self.llm:
            return 0, ""
        if not getattr(self.llm, "available", False):
            return 0, ""

        prompt = (
            "Two security findings may describe the same vulnerability. "
            "Answer with a single JSON object: "
            '{"match": true|false, "confidence": 0-100, '
            '"reason": "one sentence"}.\n\n'
            f"SAST finding:\n"
            f"  Rule: {s.rule_id}\n"
            f"  File: {s.file_path}:{s.start_line}\n"
            f"  CWE: {', '.join(s.cwe or []) or 'none'}\n"
            f"  Description: {(s.description or '')[:300]}\n"
            f"  Code: {(s.code_snippet or '')[:300]}\n\n"
            f"DAST finding:\n"
            f"  Rule: {d.rule_id}\n"
            f"  URL: {d.url}\n"
            f"  Field: {d.field_name or 'n/a'}\n"
            f"  CWE: {', '.join(d.cwe or []) or 'none'}\n"
            f"  Description: {(d.description or '')[:300]}\n"
        )

        try:
            raw = self.llm.generate(
                prompt, json_mode=True, max_tokens=200,
                purpose="triage",
            )
        except Exception as e:
            logger.debug("LLM correlation failed: %s", e)
            return 0, ""

        if not raw:
            return 0, ""

        try:
            data = json.loads(raw)
        except Exception:
            return 0, ""

        if not data.get("match"):
            return 0, "llm_reject"

        conf = int(data.get("confidence") or 0)
        conf = max(0, min(100, conf))
        pts = int(scoring.W_LLM_MAX * conf / 100)
        return pts, f"llm_accept:{conf}"

    @staticmethod
    def _fid(f: Finding) -> str:
        """Stable identity for dedup within one correlation pass."""
        return (
            getattr(f, "finding_id", None)
            or f"{f.source}:{f.rule_id}:{f.file_path}:{f.start_line}:{f.url}:{f.field_name}"
        )
