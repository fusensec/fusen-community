"""Gitleaks runner for secret detection.

Gitleaks is a fast, deterministic secret scanner written in Go.
The runner is a thin wrapper that:

  * Discovers the binary across Windows / macOS / Linux install
    paths.
  * Builds a ``gitleaks dir`` or ``gitleaks git`` command depending
    on whether the caller asked for history scanning.
  * Generates a temporary ``.gitleaks.toml`` when ``skip_dirs`` is
    configured, because the CLI does not have a ``--skip-dir``
    flag. Directory exclusions are expressed as allowlist path
    regexes in the config file.
  * Passes an optional ``--config`` (user custom ``.gitleaks.toml``)
    and an optional ``--baseline-path``.
  * Parses SARIF (preferred, v8.19+) or JSON (fallback).
  * Redacts every matched secret before it reaches the Finding so
    the raw credential never lands in the DB or the report.

Skip-dir handling
-----------------
The previous version passed ``--skip-dir node_modules`` on every
invocation. Gitleaks v8.21 does not recognize that flag; the
subprocess exits 126 and the runner silently returns 0 findings.
Directory exclusion now happens through a generated config file:

    [extend]
    useDefault = true

    [allowlist]
    paths = [
        '''(^|/)node_modules/''',
        '''(^|/)build/''',
        ...
    ]

The temporary file is deleted after the run. When the caller
supplies their own ``--config``, the skip_dirs list is ignored and
a warning is logged — the caller's config is authoritative.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.enums import EvidenceType, FindingSource
from core.models import Finding
from shared.file_utils import detect_language

from .base_runner import BaseRunner

logger = logging.getLogger(__name__)


# ====================================================================
# Executable discovery
# ====================================================================
def find_gitleaks() -> Optional[List[str]]:
    exe = shutil.which("gitleaks")
    if exe:
        return [exe]

    if os.name == "nt":
        candidates = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Gitleaks" / "gitleaks.exe",
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Gitleaks" / "gitleaks.exe",
            Path(os.environ.get("USERPROFILE", ""))
            / "scoop" / "shims" / "gitleaks.exe",
            Path("C:/ProgramData/chocolatey/bin/gitleaks.exe"),
        ]
        winget_root = (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Microsoft" / "WinGet" / "Packages"
        )
        if winget_root.exists():
            try:
                for p in winget_root.rglob("gitleaks.exe"):
                    candidates.append(p)
            except OSError:
                pass
        for p in candidates:
            try:
                if p.exists():
                    return [str(p)]
            except OSError:
                continue
    else:
        for p in (
            Path("/usr/local/bin/gitleaks"),
            Path("/usr/bin/gitleaks"),
            Path.home() / ".local" / "bin" / "gitleaks",
        ):
            if p.exists():
                return [str(p)]
    return None


def gitleaks_install_help() -> str:
    return (
        "Gitleaks CLI not found. Install with:\n"
        "  winget install Gitleaks.Gitleaks\n"
        "  brew install gitleaks\n"
        "  sudo apt install gitleaks\n"
        "Or download a release binary from "
        "https://github.com/gitleaks/gitleaks/releases"
    )


# ====================================================================
# Helpers
# ====================================================================
def _redact_secret(value: str) -> str:
    if not value:
        return "<redacted>"
    if len(value) <= 6:
        return "*" * len(value)
    return value[:2] + ("*" * (len(value) - 4)) + value[-2:]


def _severity_from_rule(rule_id: str, description: str = "") -> str:
    text = f"{rule_id} {description}".lower()
    critical_signals = (
        "aws", "amazon", "gcp", "google", "azure",
        "private-key", "private_key", "rsa", "pem",
        "service-account", "service_account",
        "stripe", "twilio", "sendgrid",
    )
    if any(s in text for s in critical_signals):
        return "CRITICAL"
    if any(s in text for s in ("test", "example", "sample", "dummy")):
        return "LOW"
    return "HIGH"


def _build_skip_config(skip_dirs: List[str]) -> Optional[Path]:
    """Write a temporary ``.gitleaks.toml`` with allowlist paths.

    Returns the path, or None if ``skip_dirs`` is empty or the
    write failed. The caller is responsible for deleting the file.
    """
    cleaned = [
        d.strip().strip("/").strip("\\")
        for d in (skip_dirs or [])
        if d and d.strip()
    ]
    if not cleaned:
        return None

    lines = [
        '# Auto-generated by the scanner. Deleted after the run.',
        'title = "scanner-temp"',
        '',
        '[extend]',
        'useDefault = true',
        '',
        '[allowlist]',
        'description = "skip dirs configured by the scanner"',
        'paths = [',
    ]
    for d in cleaned:
        escaped = re.escape(d)
        lines.append(f"    '''(^|/){escaped}/''',")
    lines.append(']')
    content = "\n".join(lines) + "\n"

    try:
        fd, name = tempfile.mkstemp(
            suffix=".gitleaks.toml", prefix="fusen-gitleaks-",
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        return Path(name)
    except OSError as e:
        logger.debug("Temp gitleaks config write failed: %s", e)
        return None


# ====================================================================
# Runner
# ====================================================================
class GitleaksRunner(BaseRunner):
    """Runs Gitleaks for secret detection."""

    name = "gitleaks"

    def __init__(
        self,
        scan_timeout: int = 900,
        skip_dirs: Optional[List[str]] = None,
        config_path: Optional[str] = None,
        scan_git_history: bool = False,
        max_history_depth: int = 100,
        redact: bool = True,
        baseline_path: Optional[str] = None,
    ) -> None:
        self.scan_timeout = scan_timeout
        self.skip_dirs = skip_dirs or []
        self.config_path = (config_path or "").strip() or None
        self.scan_git_history = scan_git_history
        self.max_history_depth = max_history_depth
        self.redact = True
        self.baseline_path = (
            (baseline_path or "").strip() or None
        )

        self._gitleaks_cmd = find_gitleaks()
        if not self._gitleaks_cmd:
            raise RuntimeError(gitleaks_install_help())

    @classmethod
    def is_available(cls) -> bool:
        return find_gitleaks() is not None

    # ----------------------------------------------------------------
    def _build_cmd(
        self,
        target: str,
        report_path: Path,
        report_format: str,
        temp_config: Optional[Path] = None,
    ) -> List[str]:
        cmd = list(self._gitleaks_cmd)
        if self.scan_git_history:
            cmd.append("git")
            if self.max_history_depth > 0:
                cmd.extend([
                    "--log-opts",
                    f"--max-count={self.max_history_depth}",
                ])
        else:
            cmd.append("dir")

        cmd.extend([
            "--report-format", report_format,
            "--report-path", str(report_path),
            "--no-banner",
            "--exit-code", "0",
        ])

        # Config precedence:
        #   1. User-supplied --config from the caller.
        #   2. Generated temp config with skip_dirs.
        #   3. No config; Gitleaks uses its built-in defaults.
        if self.config_path:
            cmd.extend(["--config", self.config_path])
            if self.skip_dirs:
                logger.debug(
                    "Gitleaks: user config provided; skip_dirs "
                    "list is ignored. Express directory "
                    "exclusions in the user config's "
                    "[allowlist].paths."
                )
        elif temp_config is not None:
            cmd.extend(["--config", str(temp_config)])

        if self.baseline_path:
            cmd.extend(["--baseline-path", self.baseline_path])

        cmd.append(target)
        return cmd

    # ----------------------------------------------------------------
    def _supported_formats(self) -> List[str]:
        return ["sarif", "json"]

    # ----------------------------------------------------------------
    def run(self, target: str) -> List[Finding]:
        if not Path(target).exists():
            raise FileNotFoundError(
                f"Gitleaks target does not exist: {target}"
            )

        with tempfile.TemporaryDirectory(prefix="gitleaks_") as tmp:
            tmp_path = Path(tmp)
            temp_config: Optional[Path] = None
            if not self.config_path and self.skip_dirs:
                temp_config = _build_skip_config(self.skip_dirs)
                if temp_config is not None:
                    logger.debug(
                        "Gitleaks: generated temp config at %s "
                        "for %d skip_dir(s)",
                        temp_config, len(self.skip_dirs),
                    )

            try:
                last_error = ""
                for fmt in self._supported_formats():
                    report_path = tmp_path / f"report.{fmt}"
                    findings = self._run_with_format(
                        target, report_path, fmt, temp_config,
                    )
                    if findings is not None:
                        logger.info(
                            "Gitleaks produced %d secret findings",
                            len(findings),
                        )
                        return findings
                    last_error = f"format={fmt} failed"
                logger.error(
                    "Gitleaks: all formats failed (%s)", last_error,
                )
                return []
            finally:
                if temp_config is not None:
                    try:
                        temp_config.unlink()
                    except OSError:
                        pass

    def _run_with_format(
        self,
        target: str,
        report_path: Path,
        fmt: str,
        temp_config: Optional[Path],
    ) -> Optional[List[Finding]]:
        cmd = self._build_cmd(
            target, report_path, fmt, temp_config,
        )
        logger.info("Running: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=self.scan_timeout, shell=False,
            )
        except subprocess.TimeoutExpired:
            logger.error(
                "Gitleaks timed out after %ds", self.scan_timeout,
            )
            return []
        except FileNotFoundError as e:
            raise RuntimeError(gitleaks_install_help()) from e
        except OSError as e:
            logger.error("Gitleaks exec failed: %s", e)
            return []

        if result.returncode != 0:
            stderr = (result.stderr or "")[:500]
            logger.debug(
                "Gitleaks exit=%d (%s): %s",
                result.returncode, fmt, stderr,
            )
            if "unknown report format" in stderr.lower() or \
               "invalid report format" in stderr.lower() or \
               "sarif" in stderr.lower():
                return None
            return []

        if not report_path.exists():
            logger.debug(
                "Gitleaks produced no report file for format %s", fmt,
            )
            return []

        try:
            raw = report_path.read_text(encoding="utf-8")
        except OSError as e:
            logger.error("Gitleaks report read failed: %s", e)
            return []

        if not raw.strip():
            return []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            logger.error("Gitleaks report JSON parse failed: %s", e)
            return None

        if fmt == "sarif":
            return self._parse_sarif(data)
        return self._parse_json(data)

    # ----------------------------------------------------------------
    def _parse_sarif(self, sarif: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        rules_meta: Dict[str, Dict[str, Any]] = {}

        for run in sarif.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            for rule in driver.get("rules", []):
                rid = rule.get("id", "")
                if rid:
                    rules_meta[rid] = rule

            for result in run.get("results", []):
                rule_id = result.get("ruleId", "gitleaks.unknown")
                message = result.get("message", {}).get("text", "")
                meta = rules_meta.get(rule_id, {})
                description = meta.get("shortDescription", {}).get(
                    "text", message,
                )

                for loc in result.get("locations", []):
                    phys = loc.get("physicalLocation", {})
                    uri = phys.get("artifactLocation", {}).get("uri", "")
                    region = phys.get("region", {})
                    start = region.get("startLine", 0)
                    end = region.get("endLine", start)
                    snippet = region.get("snippet", {}).get("text", "")

                    severity = _severity_from_rule(rule_id, description)
                    redacted = _redact_secret(snippet)

                    findings.append(Finding(
                        source=FindingSource.SECRET.value,
                        rule_id=f"SECRET:{rule_id}",
                        category="Secret",
                        file_path=uri,
                        start_line=start,
                        end_line=end,
                        severity=severity,
                        cwe=["CWE-798"],
                        owasp=["A07:2021"],
                        description=(
                            f"[SECRET] {description or rule_id} "
                            f"detected in {Path(uri).name or uri} "
                            f"at line {start}. The value has been "
                            f"redacted."
                        ),
                        evidence=f"Line {start}: {redacted}",
                        evidence_type=EvidenceType.STATIC.value,
                        code_snippet=f"Line {start}: {redacted}",
                        references=[
                            "https://cwe.mitre.org/data/definitions/"
                            "798.html",
                        ],
                        reasoning="",
                    ))
        return self._dedupe_and_sort(findings)

    # ----------------------------------------------------------------
    def _parse_json(self, data: Any) -> List[Finding]:
        findings: List[Finding] = []
        if not isinstance(data, list):
            logger.error(
                "Gitleaks JSON: expected list, got %s",
                type(data).__name__,
            )
            return findings

        for leak in data:
            if not isinstance(leak, dict):
                continue
            rule_id = leak.get("RuleID") or "gitleaks.unknown"
            description = leak.get("Description") or rule_id
            file_path = leak.get("File") or ""
            start = int(leak.get("StartLine") or 0)
            end = int(leak.get("EndLine") or start)
            secret = leak.get("Secret") or ""
            match = leak.get("Match") or ""
            redacted_source = secret or match
            redacted = _redact_secret(redacted_source)

            severity = _severity_from_rule(rule_id, description)

            history_bits: List[str] = []
            commit = leak.get("Commit")
            if commit:
                history_bits.append(f"commit {str(commit)[:8]}")
            author = leak.get("Author")
            if author:
                history_bits.append(f"author {author}")
            date = leak.get("Date")
            if date:
                history_bits.append(f"date {date}")
            history_note = (
                " (found in git history: "
                + ", ".join(history_bits) + ")"
                if history_bits else ""
            )

            findings.append(Finding(
                source=FindingSource.SECRET.value,
                rule_id=f"SECRET:{rule_id}",
                category="Secret",
                file_path=file_path,
                start_line=start,
                end_line=end,
                severity=severity,
                cwe=["CWE-798"],
                owasp=["A07:2021"],
                description=(
                    f"[SECRET] {description} detected in "
                    f"{Path(file_path).name or file_path or '?'} at "
                    f"line {start}. The value has been redacted."
                    f"{history_note}"
                ),
                evidence=f"Line {start}: {redacted}",
                evidence_type=EvidenceType.STATIC.value,
                code_snippet=f"Line {start}: {redacted}",
                references=[
                    "https://cwe.mitre.org/data/definitions/798.html",
                ],
                reasoning="",
            ))
        return self._dedupe_and_sort(findings)

    # ----------------------------------------------------------------
    @staticmethod
    def _dedupe_and_sort(findings: List[Finding]) -> List[Finding]:
        seen: set = set()
        unique: List[Finding] = []
        for f in findings:
            key = (
                f.rule_id,
                f.file_path or "",
                f.start_line or 0,
            )
            if key in seen:
                continue
            seen.add(key)
            unique.append(f)
        unique.sort(
            key=lambda f: (
                f.file_path or "",
                f.start_line or 0,
                f.rule_id,
            ),
        )
        return unique