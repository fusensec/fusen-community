"""SCA runner used by DAST when ``--source`` is provided.

Reuses the existing ``sast.runners.trivy_runner.TrivyRunner`` so the
DAST report and the SAST report show identical Trivy findings for
the same target codebase.

Runs the ``vuln`` scanner only by default. The ``secret`` scanner
is SAST's job; running it in DAST would duplicate findings the
SAST pipeline already emits.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

from core.models import Finding
from sast.runners.trivy_runner import TrivyRunner
from shared.runners.trivy_runner import TrivyRunner   # ← was: from sast.runners.trivy_runner
logger = logging.getLogger(__name__)


class DastScaRunner:
    """Runs Trivy against a local source directory."""

    def __init__(
        self,
        source_path: str | Path,
        scanners: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        ignore_unfixed: bool = False,
        scan_timeout: int = 1800,
        skip_dirs: Optional[List[str]] = None,
        db_repository: str = "ghcr.io/aquasecurity/trivy-db:2",
        java_db_repository: str = "ghcr.io/aquasecurity/trivy-java-db:1",
        offline_scan: bool = False,
    ) -> None:
        self.source = Path(source_path)
        if not self.source.exists():
            raise FileNotFoundError(
                f"SCA source not found: {self.source}"
            )
        # Default to dependency CVEs only.
        self._runner = TrivyRunner(
            scanners=scanners or ["vuln"],
            severity=severity or [
                "CRITICAL", "HIGH", "MEDIUM", "LOW",
            ],
            ignore_unfixed=ignore_unfixed,
            scan_timeout=scan_timeout,
            skip_dirs=skip_dirs or [],
            db_repository=db_repository,
            java_db_repository=java_db_repository,
            offline_scan=offline_scan,
        )

    def run(self) -> List[Finding]:
        """Run Trivy and return SCA findings."""
        logger.debug("Running SCA against %s", self.source)
        return self._runner.run(str(self.source))