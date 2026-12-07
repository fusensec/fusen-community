"""Abstract analyzer interface.

Concrete implementations enrich a Finding in-place. The interface
allows adding rule-based or hosted-LLM analyzers later without
touching the orchestrator.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable, List, Optional

from core.models import Finding


class BaseAnalyzer(ABC):
    """Common interface for post-processing analyzers."""

    @abstractmethod
    def analyze(self, finding: Finding) -> Finding:
        """Enrich one finding in place and return it."""
        raise NotImplementedError

    @abstractmethod
    def analyze_all(
        self,
        findings: List[Finding],
        progress_cb: Optional[Callable[[int, int, Finding], None]] = None,
    ) -> None:
        """Enrich many findings."""
        raise NotImplementedError