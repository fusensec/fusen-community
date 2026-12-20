"""Container image scanner (Trivy image mode).

Scans an image reference (``repo/name:tag``) or a saved image archive
(``image.tar``) for OS/package CVEs and embedded secrets. Results use the
same unified :class:`Finding` shape as SAST/SCA, with an ``IMAGE:`` prefix.

Requires the Trivy binary — the worker image already installs it.
"""
from __future__ import annotations

import logging
from typing import List

from core.models import Finding
from core.enums import Verdict
from shared.runners.trivy_runner import TrivyRunner

from .base_runner import BaseRunner

logger = logging.getLogger(__name__)


class ImageRunner(BaseRunner):
    name = "image"

    @classmethod
    def is_available(cls) -> bool:
        return TrivyRunner.is_available()

    def __init__(self, scan_timeout: int = 900) -> None:
        self.scan_timeout = scan_timeout
        self.last_components = []
        self._trivy = TrivyRunner(
            scan_timeout=scan_timeout,
            scan_mode="image",
            scanners=["vuln", "secret"],
            offline_scan=False,
        )

    def run(self, target: str) -> List[Finding]:
        if not target or not target.strip():
            raise ValueError("image target must be a reference or tar path")
        findings = self._trivy.run(target.strip())
        self.last_components = list(getattr(self._trivy, 'last_components', []) or [])
        for f in findings:
            f.rule_id = "IMAGE:" + f.rule_id
            f.category = "Container image / " + f.category
            # Trivy reports are authoritative scanner output; mark them as
            # high-confidence so CI/SARIF exports include them.
            f.confidence = "HIGH"
            f.confidence_score = 95
            # Trivy output is authoritative: without this the PDF/report
            # generator filters findings out as UNCERTAIN.
            f.verdict = Verdict.TRUE_POSITIVE.value
            f.reasoning = "Trivy image scan (vulnerability/secret signature)"
            if not f.file_path:
                f.file_path = target.strip()
        logger.info("Image scan of %s produced %d finding(s)", target, len(findings))
        return findings
