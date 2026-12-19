"""Checkov runner for infrastructure-as-code (Terraform, YAML).

Checkov is open source (Apache-2.0) and catches misconfiguration in IaC that
Semgrep's generic rules do not cover: public S3 buckets, unrestricted
security groups, missing encryption, privileged Kubernetes containers, etc.

Install: ``pip install checkov``
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_runner import BaseRunner

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
    "LOW": "LOW", "INFO": "INFO",
}

_FRAMEWORK_HINT = {
    "terraform": "Terraform",
    "yaml": "Kubernetes / CloudFormation",
}


class CheckovRunner(BaseRunner):
    """Runs Checkov against IaC files in a target directory."""

    name = "checkov"

    def __init__(self, scan_timeout: int = 900) -> None:
        self.scan_timeout = scan_timeout
        self._exe = shutil.which("checkov")

    @classmethod
    def is_available(cls) -> bool:
        return shutil.which("checkov") is not None

    def run(self, target: str, language: str = "terraform") -> List[Finding]:
        if not self._exe:
            raise RuntimeError("Checkov is not installed (pip install checkov)")
        root = Path(target)
        if not root.exists():
            raise FileNotFoundError(f"Checkov target does not exist: {target}")

        with tempfile.TemporaryDirectory(prefix="checkov-") as tmp:
            out = Path(tmp) / "results.json"
            cmd = [
                self._exe, "-d", target, "-o", "json", "--output-file",
                str(out), "--quiet",
            ]
            logger.info("Running: %s", " ".join(cmd))
            try:
                subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=self.scan_timeout, check=False,
                )
            except subprocess.TimeoutExpired:
                logger.error("Checkov timed out after %ds", self.scan_timeout)
                return []
            if not out.exists():
                return []
            try:
                data = json.loads(out.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                logger.error("Checkov output not JSON: %s", e)
                return []

        findings: List[Finding] = []
        for result in data.get("results", []) or []:
            check_result = result.get("check_result") or {}
            if str(check_result.get("result", "")).upper() != "FAIL":
                continue
            findings.append(self._to_finding(result, language))
        logger.info("Checkov produced %d finding(s)", len(findings))
        return findings

    @staticmethod
    def _to_finding(r: dict, language: str) -> Finding:
        check_id = str(r.get("check_id") or "unknown")
        check_name = str(r.get("check_name") or check_id)
        path = str(r.get("file_path") or "")
        line = int(r.get("line_range", {}).get("start") or 0)
        severity = _SEVERITY_MAP.get(
            str(r.get("severity") or "").upper(), "MEDIUM",
        )
        guideline = str(r.get("guideline") or "")
        framework = _FRAMEWORK_HINT.get(language, "IaC")
        return Finding(
            source=FindingSource.SAST.value,
            rule_id=f"CHECKOV:{check_id}",
            category=f"SAST (Checkov - {framework})",
            file_path=path, start_line=line, end_line=line,
            severity=severity, confidence="HIGH",
            cwe=[], owasp=[],
            description=f"{check_name}: {framework} misconfiguration",
            evidence="", evidence_type=EvidenceType.STATIC.value,
            code_snippet="",
            mitigation=(
                f"Apply the Checkov guideline for {check_id}: "
                f"{guideline or 'see https://docs.prismacloud.io/checkov'}"
            ),
            verdict="UNCERTAIN",
            references=[guideline or "https://docs.prismacloud.io/checkov"],
        )
