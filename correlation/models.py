"""Dataclasses returned by the correlation engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.models import Finding


@dataclass
class CorrelationMatch:
    """One matched pair (SAST finding + DAST finding)."""

    primary_finding: Finding     # SAST side
    secondary_finding: Finding   # DAST side
    combined_title: str = ""
    combined_severity: str = "UNKNOWN"
    combined_description: str = ""
    combined_mitigation: str = ""
    confidence_score: int = 0
    match_signals: dict[str, Any] = field(default_factory=dict)
