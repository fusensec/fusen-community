"""Semgrep runner (OSS and Pro).

Performance fixes for Windows:

  1. ``install-semgrep-pro`` is skipped when the Pro binary is
     already present. Detection uses a sentinel file at
     ``~/.semgrep/.fusen-pro-installed`` plus a filesystem walk
     derived from the running Python installation.

  2. The Pro login check is opt-in. ``semgrep login --check`` and
     ``semgrep whoami`` each cost ~20s on Windows. Local Pro scans
     with the public registry packs do not need an account, so the
     check is skipped by default. Set ``require_pro_login: true``
     in ``sastconfig.yaml`` if you use Semgrep's cloud platform.

  3. ``--disable-version-check`` is passed to every Semgrep
     invocation.

Crash handling
--------------
Exit codes: 0 = clean, 1 = findings, 2+ = error, <0 = signal.
A negative return code means Semgrep crashed. This version
raises ``RuntimeError`` for any non-{0, 1} exit.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.enums import FindingSource, EvidenceType
from core.models import Finding
from shared.file_utils import detect_language

from .base_runner import BaseRunner

logger = logging.getLogger(__name__)


_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# ====================================================================
# Process-lifetime caches
# ====================================================================
_PRO_LOGIN_CACHE: Optional[bool] = None
_PRO_INSTALLED_CACHE: Optional[bool] = None


# ====================================================================
# Executable discovery
# ====================================================================
def find_semgrep() -> Optional[List[str]]:
    exe = shutil.which("semgrep")
    if exe:
        return [exe]

    if os.name == "nt":
        scripts = Path(sys.executable).parent / "Scripts"
        for candidate in ("semgrep.exe", "semgrep.cmd", "semgrep.bat"):
            p = scripts / candidate
            if p.exists():
                return [str(p)]
    else:
        for p in (
            Path.home() / ".local" / "bin" / "semgrep",
            Path("/usr/local/bin/semgrep"),
            Path("/usr/bin/semgrep"),
        ):
            if p.exists():
                return [str(p)]

    try:
        result = subprocess.run(
            [sys.executable, "-m", "semgrep", "--version"],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=15,
        )
        if result.returncode == 0:
            return [sys.executable, "-m", "semgrep"]
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass
    return None


def semgrep_install_help() -> str:
    return (
        "Semgrep CLI not found.\n"
        f'Install it into the same interpreter: "{sys.executable}" '
        "-m pip install --upgrade semgrep"
    )


# ====================================================================
# Pro install detection
# ====================================================================
def _pro_marker_path() -> Path:
    return Path.home() / ".semgrep" / ".fusen-pro-installed"


def _write_pro_marker() -> None:
    marker = _pro_marker_path()
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("1\n", encoding="utf-8")
        logger.debug("Wrote Pro sentinel: %s", marker)
    except OSError as e:
        logger.debug("Could not write Pro sentinel: %s", e)


def _pro_binary_candidates() -> List[Path]:
    """Return every path where the Pro binary might live.

    Order matters. The first two sources are derived from the
    running Python installation and are the correct locations on
    every modern install.
    """
    out: List[Path] = []

    # 1. sysconfig purelib.
    try:
        purelib = sysconfig.get_paths().get("purelib")
        if purelib:
            base = Path(purelib) / "semgrep" / "bin"
            out.append(base / "semgrep-core-proprietary.exe")
            out.append(base / "semgrep-core-proprietary")
    except Exception as e:
        logger.debug("sysconfig lookup failed: %s", e)

    # 2. Walk up from sys.executable.
    try:
        py_root = Path(sys.executable).parent
        for sub in ("Lib", "lib"):
            base = (
                py_root / sub / "site-packages"
                / "semgrep" / "bin"
            )
            out.append(base / "semgrep-core-proprietary.exe")
            out.append(base / "semgrep-core-proprietary")
    except Exception:
        pass

    # 3. Legacy fallbacks.
    if os.name == "nt":
        bases = [
            os.environ.get("LOCALAPPDATA", ""),
            os.environ.get("APPDATA", ""),
        ]
        for base in bases:
            if not base:
                continue
            b = Path(base)
            out.extend([
                b / "semgrep" / "semgrep-core-proprietary.exe",
                b / "semgrep" / "bin"
                / "semgrep-core-proprietary.exe",
                b / "Programs" / "semgrep"
                / "semgrep-core-proprietary.exe",
            ])
    else:
        out.extend([
            Path.home() / ".local" / "bin"
            / "semgrep-core-proprietary",
            Path.home() / ".semgrep" / "bin"
            / "semgrep-core-proprietary",
            Path("/usr/local/bin") / "semgrep-core-proprietary",
        ])

    return out


def _pro_binary_present() -> bool:
    """True only if a real Pro binary exists on disk.

    The sentinel is a *cache*, not proof of installation: older
    code wrote it even when ``install-semgrep-pro`` failed, which
    made Pro appear ready and produced ``semgrep scan --pro``
    failures instead of a clean OSS fallback.
    """
    try:
        return any(
            p.exists() for p in _pro_binary_candidates()
            if p
        )
    except OSError:
        return False


def _pro_installed() -> bool:
    global _PRO_INSTALLED_CACHE
    if _PRO_INSTALLED_CACHE is not None:
        return _PRO_INSTALLED_CACHE

    if _pro_binary_present():
        _write_pro_marker()
        _PRO_INSTALLED_CACHE = True
        return True

    _PRO_INSTALLED_CACHE = False
    return False


# ====================================================================
# Pro login (opt-in)
# ====================================================================
def _check_pro_login(semgrep_cmd: List[str]) -> bool:
    """Return True if the CLI reports a valid Pro session.

    Only called when ``require_pro_login`` is true. Each check
    runs two subprocesses; on Windows each costs ~20s. Cached for
    the process lifetime.
    """
    global _PRO_LOGIN_CACHE
    if _PRO_LOGIN_CACHE is not None:
        return _PRO_LOGIN_CACHE

    result = False
    for args in (["login", "--check"], ["whoami"]):
        try:
            r = subprocess.run(
                semgrep_cmd + args,
                capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=30,
            )
            if r.returncode == 0:
                result = True
                break
        except (
            subprocess.TimeoutExpired, FileNotFoundError, OSError,
        ):
            continue

    _PRO_LOGIN_CACHE = result
    logger.debug(
        "Semgrep Pro login state: %s",
        "logged in" if result else "no",
    )
    return result


def _login_pro(semgrep_cmd: List[str]) -> bool:
    try:
        r = subprocess.run(
            semgrep_cmd + ["login"],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=300,
        )
        return r.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False


# ====================================================================
# Metadata normalizers
# ====================================================================
def _normalize_severity(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    if isinstance(value, dict):
        for key in ("score", "level", "type", "value"):
            if key in value:
                return _normalize_severity(value[key])
        return "UNKNOWN"

    s = str(value).strip()
    if not s:
        return "UNKNOWN"
    try:
        score = float(s)
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0:
            return "LOW"
        return "UNKNOWN"
    except ValueError:
        pass

    upper = s.upper()
    for sev in _SEV_ORDER:
        if sev in upper:
            return sev
    if "ERROR" in upper:
        return "HIGH"
    if "WARNING" in upper:
        return "MEDIUM"
    if "NOTE" in upper or "INFO" in upper:
        return "LOW"
    return "UNKNOWN"


def _extract_cwe(props: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    raw = props.get("cwe")
    if raw:
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            if isinstance(item, str):
                m = re.search(r"CWE-\d+", item, re.IGNORECASE)
                if m:
                    out.append(m.group(0).upper())
            elif isinstance(item, dict):
                v = (
                    item.get("id")
                    or item.get("cwe")
                    or item.get("value")
                )
                if v:
                    m = re.search(
                        r"CWE-\d+", str(v), re.IGNORECASE,
                    )
                    if m:
                        out.append(m.group(0).upper())
    for key in ("tags", "references"):
        raw = props.get(key)
        if not raw:
            continue
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            if isinstance(item, str):
                m = re.search(r"CWE-\d+", item, re.IGNORECASE)
                if m:
                    out.append(m.group(0).upper())
    seen, uniq = set(), []
    for c in out:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq


def _extract_owasp(props: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    raw = props.get("owasp")
    if raw:
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            if isinstance(item, str):
                m = re.search(r"A\d{2}:\d{4}", item)
                if m:
                    out.append(m.group(0))
            elif isinstance(item, dict):
                v = item.get("id") or item.get("value")
                if v:
                    out.append(str(v))
    for key in ("references", "tags"):
        raw = props.get(key)
        if not raw:
            continue
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            if isinstance(item, str):
                m = re.search(r"A\d{2}:\d{4}", item)
                if m:
                    out.append(m.group(0))
    seen, uniq = set(), []
    for o in out:
        if o not in seen:
            seen.add(o)
            uniq.append(o)
    return uniq


def _extract_references(props: Dict[str, Any]) -> List[str]:
    raw = props.get("references", [])
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [str(r) for r in raw if r]


# ====================================================================
# Runner
# ====================================================================
class SemgrepRunner(BaseRunner):
    """Runs Semgrep (OSS or Pro) and returns SAST findings."""

    name = "semgrep"

    def __init__(
        self,
        configs: List[str],
        timeout: int = 300,
        max_target_bytes: int = 5_000_000,
        exclude_paths: Optional[List[str]] = None,
        use_pro: bool = False,
        auto_login: bool = False,
        install_pro: bool = True,
        fallback_to_oss: bool = True,
        scan_timeout: int = 3600,
        jobs: int = 0,
        max_memory_mb: int = 0,
        require_pro_login: bool = False,
    ) -> None:
        self.configs = configs
        self.timeout = timeout
        self.max_target_bytes = max_target_bytes
        self.exclude_paths = exclude_paths or []
        self.use_pro = use_pro
        self.auto_login = auto_login
        self.install_pro = install_pro
        self.fallback_to_oss = fallback_to_oss
        self.scan_timeout = scan_timeout
        self.jobs = int(jobs)
        self.max_memory_mb = int(max_memory_mb)
        self.require_pro_login = bool(require_pro_login)
        self.pro_active = False

        self._semgrep_cmd = find_semgrep()
        if not self._semgrep_cmd:
            raise RuntimeError(semgrep_install_help())

        if self.use_pro:
            self.pro_active = self._ensure_pro_ready()
            if not self.pro_active and not self.fallback_to_oss:
                raise RuntimeError(
                    "Semgrep Pro required but unavailable and "
                    "fallback_to_oss is disabled."
                )

    @classmethod
    def is_available(cls) -> bool:
        return find_semgrep() is not None

    # ----------------------------------------------------------------
    def _ensure_pro_ready(self) -> bool:
        """Ensure the Pro binary is installed.

        Login is only checked when ``require_pro_login`` is true.
        Local Pro scans with public registry packs do not need a
        Semgrep account; the binary runs standalone. Each login
        check costs ~43s on Windows because it runs two
        subprocesses that each make a network call.
        """
        global _PRO_INSTALLED_CACHE

        # --- Install (once) --------------------------------------
        if self.install_pro and not _pro_installed():
            logger.info(
                "Semgrep Pro not installed; running "
                "install-semgrep-pro (this runs once)"
            )
            try:
                r = subprocess.run(
                    self._semgrep_cmd + ["install-semgrep-pro"],
                    capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    timeout=300,
                )
                logger.info(
                    "install-semgrep-pro exited %d", r.returncode,
                )
                if r.returncode != 0:
                    logger.warning(
                        "install-semgrep-pro stderr: %s",
                        (r.stderr or "")[:300],
                    )
            except (
                subprocess.TimeoutExpired,
                FileNotFoundError,
                OSError,
            ) as e:
                logger.warning(
                    "install-semgrep-pro failed: %s", e,
                )
            # Cache the outcome so a missing token does not make
            # every scan retry the install. A worker restart
            # re-evaluates (e.g. after the user adds a token).
            _PRO_INSTALLED_CACHE = None if _pro_binary_present() else False
        else:
            logger.debug(
                "Semgrep Pro already installed; skipping install"
            )

        # Verify the binary really exists before claiming Pro is
        # usable. install-semgrep-pro can exit non-zero (no token,
        # no network) while leaving no proprietary binary behind.
        if not _pro_binary_present():
            logger.warning(
                "Semgrep Pro binary not available; Pro disabled"
            )
            return False
        _write_pro_marker()

        # --- Login (opt-in) --------------------------------------
        if not self.require_pro_login:
            logger.debug(
                "Semgrep Pro login check skipped "
                "(require_pro_login is false)"
            )
            return True

        if _check_pro_login(self._semgrep_cmd):
            return True
        if self.auto_login:
            logged_in = _login_pro(self._semgrep_cmd)
            global _PRO_LOGIN_CACHE
            _PRO_LOGIN_CACHE = None
            return logged_in
        return False

    # ----------------------------------------------------------------
    def _build_cmd(self, target: str) -> List[str]:
        cmd = list(self._semgrep_cmd)
        if self.pro_active:
            cmd.append("--pro")
        cmd.extend([
            "--sarif", "--quiet", "--metrics=off",
            "--disable-version-check",
            "--max-target-bytes", str(self.max_target_bytes),
            "--timeout", str(self.timeout),
        ])
        if self.jobs > 0:
            cmd.extend(["--jobs", str(self.jobs)])
        if self.max_memory_mb > 0:
            cmd.extend(["--max-memory", str(self.max_memory_mb)])
        for cfg in self.configs:
            cmd.extend(["--config", cfg])
        for ex in self.exclude_paths:
            cmd.extend(["--exclude", ex])
        cmd.append(target)
        return cmd

    # ----------------------------------------------------------------
    def run(self, target: str) -> List[Finding]:
        if not Path(target).exists():
            raise FileNotFoundError(
                f"Scan target does not exist: {target}"
            )

        cmd = self._build_cmd(target)
        logger.info("Running: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=self.scan_timeout, shell=False,
            )
        except subprocess.TimeoutExpired:
            logger.error(
                "Semgrep timed out after %ds", self.scan_timeout,
            )
            raise RuntimeError(
                f"Semgrep timed out after {self.scan_timeout}s"
            )
        except FileNotFoundError as e:
            raise RuntimeError(semgrep_install_help()) from e

        # Pro can fail at run time even after init said it was
        # ready (missing proprietary binary, login/token error,
        # Pro-only rule unavailable). Honour fallback_to_oss by
        # actually re-running the scan with the OSS engine once.
        if (
            self.pro_active
            and self.fallback_to_oss
            and result.returncode not in (0, 1)
        ):
            logger.warning(
                "Semgrep Pro scan failed (exit %d); retrying with "
                "the OSS engine (fallback_to_oss=true). stderr: %s",
                result.returncode, (result.stderr or "")[:300],
            )
            self.pro_active = False
            cmd = self._build_cmd(target)
            logger.info("Running OSS fallback: %s", " ".join(cmd))
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    timeout=self.scan_timeout, shell=False,
                )
            except subprocess.TimeoutExpired:
                raise RuntimeError(
                    f"Semgrep timed out after {self.scan_timeout}s"
                )
            except FileNotFoundError as e:
                raise RuntimeError(semgrep_install_help()) from e

        if result.returncode < 0:
            stderr = (result.stderr or "")[:2000]
            logger.error(
                "Semgrep crashed with signal %d. stderr: %s",
                -result.returncode, stderr,
            )
            raise RuntimeError(
                f"Semgrep was killed by signal "
                f"{-result.returncode}. Common causes: invalid "
                f"rule file, invalid config, or out-of-memory. "
                f"stderr: {stderr}"
            )

        if result.returncode not in (0, 1):
            stderr = (result.stderr or "")[:2000]
            logger.error(
                "Semgrep exited %d. stderr: %s",
                result.returncode, stderr,
            )
            raise RuntimeError(
                f"Semgrep exited with code {result.returncode}. "
                f"stderr: {stderr}"
            )

        if not (result.stdout or "").strip():
            if result.returncode == 0:
                logger.info("Semgrep: clean run, no findings")
                return []
            logger.warning(
                "Semgrep exited 1 but produced no SARIF output. "
                "stderr: %s", (result.stderr or "")[:500],
            )
            return []

        try:
            sarif = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            logger.error("Failed to parse SARIF: %s", e)
            return []

        findings = self._parse_sarif(sarif)
        logger.info(
            "Semgrep produced %d raw findings", len(findings),
        )
        return findings

    # ----------------------------------------------------------------
    def _parse_sarif(
        self, sarif: Dict[str, Any],
    ) -> List[Finding]:
        findings: List[Finding] = []
        rules_meta: Dict[str, Dict[str, Any]] = {}

        for run in sarif.get("runs", []):
            for rule in run.get("tool", {}).get("driver", {}).get(
                "rules", []
            ):
                rid = rule.get("id", "")
                if rid:
                    rules_meta[rid] = rule

            for result in run.get("results", []):
                rule_id = result.get("ruleId", "unknown")
                message = result.get("message", {}).get("text", "")
                meta = rules_meta.get(rule_id, {})
                props = meta.get("properties", {}) or {}
                result_props = result.get("properties", {}) or {}
                merged = {**props, **result_props}

                severity = _normalize_severity(
                    merged.get("security-severity")
                    or merged.get("security_severity")
                    or merged.get("severity")
                    or merged.get("level")
                    or meta.get(
                        "defaultConfiguration", {},
                    ).get("level")
                    or result.get("level")
                    or "UNKNOWN"
                )
                cwe = _extract_cwe(merged)
                owasp = _extract_owasp(merged)
                references = _extract_references(merged)

                for loc in result.get("locations", []):
                    phys = loc.get("physicalLocation", {})
                    uri = phys.get(
                        "artifactLocation", {},
                    ).get("uri", "")
                    region = phys.get("region", {})
                    start_line = region.get("startLine", 0)
                    end_line = region.get("endLine", start_line)

                    snippet = ""
                    snippet_obj = region.get("snippet", {})
                    if isinstance(snippet_obj, dict):
                        snippet = snippet_obj.get("text", "")
                    if not snippet and uri and start_line:
                        snippet = self._read_line(uri, start_line)

                    findings.append(Finding(
                        source=FindingSource.SAST.value,
                        rule_id=rule_id,
                        category="SAST",
                        file_path=uri,
                        start_line=start_line,
                        end_line=end_line,
                        severity=severity,
                        cwe=cwe,
                        owasp=owasp,
                        description=message,
                        evidence=snippet,
                        evidence_type=EvidenceType.STATIC.value,
                        code_snippet=snippet,
                        references=references,
                        reasoning="",
                    ))

        dist: Dict[str, int] = {}
        for f in findings:
            dist[f.severity] = dist.get(f.severity, 0) + 1
        logger.info("Severity distribution: %s", dist)
        return findings

    @staticmethod
    def _read_line(path: str, line_no: int) -> str:
        try:
            with open(
                path, "r", encoding="utf-8", errors="replace",
            ) as f:
                for i, line in enumerate(f, 1):
                    if i == line_no:
                        return line.rstrip("\n")
        except (IOError, OSError):
            pass
        return ""