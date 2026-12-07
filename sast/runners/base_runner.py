"""Abstract scanner interface.

Every runner returns a list of unified Finding objects. Adding a
new runner (Bandit, Gitleaks, Checkov) means implementing this
interface and registering it in the orchestrator.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from core.models import Finding


class BaseRunner(ABC):
    """Common interface for all SAST-side scanners."""

    name: str = "base"

    @abstractmethod
    def run(self, target: str) -> List[Finding]:
        """Execute the scanner and return unified findings."""
        raise NotImplementedError

    @classmethod
    @abstractmethod
    def is_available(cls) -> bool:
        """Whether the scanner binary / API is reachable."""
        raise NotImplementedError