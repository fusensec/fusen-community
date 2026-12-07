"""gosec runner for Go source.

gosec uses Go's AST and SSA analyses plus taint tracking. It catches
issues Semgrep's Go rules miss (``InsecureSkipVerify`` on TLS configs,
weak random, SQL string formatting with non-parameterised queries,
decompression bombs).

Install: see https://github.com/securego/gosec#installation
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
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


def find_gosec() -> Optional[List[str]]:
    exe = shutil.which("gosec")
    if exe:
        return [exe]
    return None


class GosecRunner(BaseRunner):
    """Runs gosec against a Go target directory."""

    name = "gosec"

    def __init__(
        self,
        scan_timeout: int = 900,
        exclude_rules: Optional[List[str]] = None,
    ) -> None:
        self.scan_timeout = scan_timeout
        self.exclude_rules = exclude_rules or []
        self._cmd = find_gosec()
        if not self._cmd:
            raise RuntimeError(
                "gosec is not installed. "
                "See https://github.com/securego/gosec"
            )

    @classmethod
    def is_available(cls) -> bool:
        return find_gosec() is not None

    def run(self, target: str) -> List[Finding]:
        if not Path(target).exists():
            raise FileNotFoundError(
                f"gosec target does not exist: {target}"
            )

        with tempfile.TemporaryDirectory(prefix="gosec-") as tmp:
            out = Path(tmp) / "results.json"
            cmd = list(self._cmd) + [
                "-fmt=json",
                "-out", str(out),
                "-quiet",
                "-no-fail",
            ]
            if self.exclude_rules:
                cmd.extend([
                    "-exclude", ",".join(self.exclude_rules),
                ])
            cmd.append(f"{target}/...")

            logger.info("Running: %s", " ".join(cmd))
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.scan_timeout,
                    cwd=str(Path(target).parent),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                logger.error(
                    "gosec timed out after %ds", self.scan_timeout,
                )
                return []
            except FileNotFoundError:
                logger.error("gosec binary disappeared mid-scan")
                return []

            if not out.exists():
                return []

            try:
                data = json.loads(out.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                logger.error("gosec output not JSON: %s", e)
                return []

        findings: List[Finding] = []
        for issue in data.get("Issues", []) or []:
            findings.append(self._to_finding(issue))

        logger.info("gosec produced %d finding(s)", len(findings))
        return findings

    @staticmethod
    def _to_finding(r: dict) -> Finding:
        rule_id = str(r.get("rule_id") or "unknown")
        severity = _SEVERITY_MAP.get(
            str(r.get("severity") or "").upper(), "UNKNOWN",
        )
        confidence = str(r.get("confidence") or "UNKNOWN")
        file_path = str(r.get("file") or "")
        line = int(r.get("line") or 0)
        details = str(r.get("details") or "")
        code = str(r.get("code") or "")

        cwe = []
        cwe_raw = r.get("cwe", {})
        if isinstance(cwe_raw, dict):
            cwe_id = cwe_raw.get("id")
            if cwe_id:
                cwe.append(f"CWE-{cwe_id}")

        return Finding(
            source=FindingSource.SAST.value,
            rule_id=f"GOSEC:{rule_id}",
            category="SAST (gosec)",
            file_path=file_path,
            start_line=line,
            end_line=line,
            severity=severity,
            confidence=confidence,
            cwe=cwe,
            owasp=[],
            description=f"{rule_id}: {details}",
            evidence=code.strip(),
            evidence_type=EvidenceType.STATIC.value,
            code_snippet=code.strip(),
            mitigation=(
                f"See the gosec documentation for rule {rule_id} at "
                f"https://github.com/securego/gosec"
            ),
            verdict="UNCERTAIN",
            references=[
                "https://github.com/securego/gosec"
            ],
        )