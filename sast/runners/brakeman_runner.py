"""Brakeman runner for Ruby on Rails.

Brakeman performs deep framework-aware analysis of Rails apps. It
detects SQL injection, mass assignment, unsafe redirects, CSRF gaps,
XSS in views, and command injection in ways a language-agnostic
scanner cannot.

Requires Ruby + Brakeman: ``gem install brakeman``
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
    "High": "HIGH",
    "Medium": "MEDIUM",
    "Weak": "LOW",
    "Warning": "MEDIUM",
    "Error": "MEDIUM",
}


def find_brakeman() -> Optional[List[str]]:
    exe = shutil.which("brakeman")
    if exe:
        return [exe]
    # Try common gem paths
    for p in (
        Path.home() / ".gem" / "bin" / "brakeman",
        Path("/usr/local/bin/brakeman"),
    ):
        if p.exists():
            return [str(p)]
    return None


class BrakemanRunner(BaseRunner):
    """Runs Brakeman against a Ruby/Rails target directory."""

    name = "brakeman"

    def __init__(self, scan_timeout: int = 900) -> None:
        self.scan_timeout = scan_timeout
        self._cmd = find_brakeman()
        if not self._cmd:
            raise RuntimeError(
                "Brakeman is not installed. "
                "Install with: gem install brakeman"
            )

    @classmethod
    def is_available(cls) -> bool:
        return find_brakeman() is not None

    def run(self, target: str) -> List[Finding]:
        if not Path(target).exists():
            raise FileNotFoundError(
                f"Brakeman target does not exist: {target}"
            )

        with tempfile.TemporaryDirectory(prefix="brakeman-") as tmp:
            out = Path(tmp) / "results.json"
            cmd = list(self._cmd) + [
                "-f", "json",
                "-o", str(out),
                "--no-progress",
                "--quiet",
                target,
            ]
            logger.info("Running: %s", " ".join(cmd))
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.scan_timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                logger.error(
                    "Brakeman timed out after %ds", self.scan_timeout,
                )
                return []
            except FileNotFoundError:
                logger.error("Brakeman binary disappeared mid-scan")
                return []

            if not out.exists():
                return []

            try:
                data = json.loads(out.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                logger.error("Brakeman output not JSON: %s", e)
                return []

        findings: List[Finding] = []
        for warning in data.get("warnings", []) or []:
            findings.append(self._to_finding(warning, target))

        logger.info(
            "Brakeman produced %d finding(s)", len(findings),
        )
        return findings

    @staticmethod
    def _to_finding(w: dict, target: str) -> Finding:
        warning_type = str(w.get("warning_type") or "unknown")
        message = str(w.get("message") or "")
        file_path = str(w.get("file") or "")
        line = int(w.get("line") or 0)
        severity = _SEVERITY_MAP.get(
            str(w.get("confidence") or ""), "UNKNOWN",
        )
        cwe_id = w.get("cwe_id")
        cwe = [f"CWE-{cwe_id}"] if cwe_id else []

        if file_path and not file_path.startswith("/"):
            file_path = str(Path(target) / file_path)

        return Finding(
            source=FindingSource.SAST.value,
            rule_id=f"BRAKEMAN:{warning_type.replace(' ', '_')}",
            category="SAST (Brakeman)",
            file_path=file_path,
            start_line=line,
            end_line=line,
            severity=severity,
            confidence=(
                "HIGH" if str(w.get("confidence")) == "High"
                else "MEDIUM"
            ),
            cwe=cwe,
            owasp=[],
            description=f"{warning_type}: {message}",
            evidence=str(w.get("code") or "").strip(),
            evidence_type=EvidenceType.STATIC.value,
            code_snippet=str(w.get("code") or "").strip(),
            mitigation=(
                "Review the Brakeman warning guidance at "
                "https://brakemanscanner.org/docs/warning_types/ "
                "and apply the recommended fix."
            ),
            verdict="UNCERTAIN",
            references=["https://brakemanscanner.org/docs/"],
        )