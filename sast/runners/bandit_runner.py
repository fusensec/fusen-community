"""Bandit runner for Python source.

Bandit is a pure-Python AST scanner. It catches patterns Semgrep's
Python rules miss because it reasons about Python's specific
constructs (``subprocess`` shell calls, ``pickle.loads``, weak crypto
imports, ``eval`` with dynamic input, ``assert`` used for auth).

Install: ``pip install bandit``
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_runner import BaseRunner

logger = logging.getLogger(__name__)


_SEVERITY_MAP = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNDEFINED": "UNKNOWN",
}


def find_bandit() -> Optional[List[str]]:
    exe = shutil.which("bandit")
    if exe:
        return [exe]
    try:
        r = subprocess.run(
            [sys.executable, "-m", "bandit", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0:
            return [sys.executable, "-m", "bandit"]
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


class BanditRunner(BaseRunner):
    """Runs Bandit against a Python target directory."""

    name = "bandit"

    def __init__(
        self,
        scan_timeout: int = 900,
        skip_dirs: Optional[List[str]] = None,
    ) -> None:
        self.scan_timeout = scan_timeout
        self.skip_dirs = skip_dirs or []
        self._cmd = find_bandit()
        if not self._cmd:
            raise RuntimeError(
                "Bandit is not installed. "
                "Install with: pip install bandit"
            )

    @classmethod
    def is_available(cls) -> bool:
        return find_bandit() is not None

    def run(self, target: str) -> List[Finding]:
        if not Path(target).exists():
            raise FileNotFoundError(
                f"Bandit target does not exist: {target}"
            )

        with tempfile.TemporaryDirectory(prefix="bandit-") as tmp:
            out = Path(tmp) / "results.json"
            cmd = list(self._cmd) + [
                "-r", target,
                "-f", "json",
                "-o", str(out),
                "-q",
            ]
            for d in self.skip_dirs:
                cmd.extend(["-x", d])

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
                    "Bandit timed out after %ds", self.scan_timeout,
                )
                return []
            except FileNotFoundError:
                logger.error("Bandit binary disappeared mid-scan")
                return []

            if not out.exists():
                return []

            try:
                data = json.loads(out.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                logger.error("Bandit output not JSON: %s", e)
                return []

        findings: List[Finding] = []
        for result in data.get("results", []) or []:
            findings.append(self._to_finding(result))

        logger.info("Bandit produced %d finding(s)", len(findings))
        return findings

    @staticmethod
    def _to_finding(r: dict) -> Finding:
        test_id = str(r.get("test_id") or "unknown")
        test_name = str(r.get("test_name") or test_id)
        filename = str(r.get("filename") or "")
        line = int(r.get("line_number") or 0)
        severity = _SEVERITY_MAP.get(
            str(r.get("issue_severity") or "").upper(), "UNKNOWN",
        )
        confidence = str(r.get("issue_confidence") or "UNKNOWN")
        issue_text = str(r.get("issue_text") or "")
        code = str(r.get("code") or "")

        cwe = []
        cwe_id = r.get("issue_cwe", {}).get("id")
        if cwe_id:
            cwe.append(f"CWE-{cwe_id}")

        return Finding(
            source=FindingSource.SAST.value,
            rule_id=f"BANDIT:{test_id}",
            category="SAST (Bandit)",
            file_path=filename,
            start_line=line,
            end_line=line,
            severity=severity,
            confidence=confidence,
            cwe=cwe,
            owasp=[],
            description=f"{test_name}: {issue_text}",
            evidence=code.strip(),
            evidence_type=EvidenceType.STATIC.value,
            code_snippet=code.strip(),
            mitigation=(
                f"Review the Bandit advisory for {test_id} "
                f"(https://bandit.readthedocs.io/) and apply the "
                f"recommended fix."
            ),
            verdict="UNCERTAIN",
            references=[
                f"https://bandit.readthedocs.io/en/latest/plugins/{test_id.lower()}.html"
            ],
        )