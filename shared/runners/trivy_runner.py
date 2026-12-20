"""Trivy runner for SCA + Secrets. Shared by SAST and DAST.

Two scan modes
--------------
``scan_mode="fs"`` (default) runs ``trivy fs <dir>`` — a filesystem
scan against a source tree. Used by SAST and by ``DastScaRunner``
when ``--source`` is passed.

``scan_mode="sbom"`` runs ``trivy sbom <file>`` — a scan against
a synthesized CycloneDX SBOM. Used by the DAST client-library
cascade, which builds an SBOM from the libraries the browser
actually loaded.

Both modes share the same subprocess plumbing, the same JSON
output shape, and the same severity normalization. The
``--skip-dirs`` flag is fs-only and is omitted in sbom mode.

Two output shapes
-----------------
``run(target)`` returns ``List[Finding]`` — the unified finding
shape SAST already consumes. Unchanged from the previous version.

``run_as_dicts(target)`` returns ``Dict[Tuple[str, str], List[dict]]``
— vulns grouped by ``(package_lower, installed_version)`` in the
OSV shape the DAST client-library cascade's ``build_findings``
consumes. This is the new method the DAST path uses.

Enhancements (unchanged from prior version)
-------------------------------------------
* ``detection_priority`` — Trivy's ``--detection-priority`` flag
  (v0.55+). ``"precise"`` minimizes false positives; the default
  in recent Trivy. ``"precise"`` is the default; empty
  string omits the flag entirely for compatibility with old builds.
* ``config_file`` — path to an optional ``trivy.yaml`` for teams
  that need to override Trivy's DB mirrors or auth.
* ``.trivyignore`` in the scan root is honored automatically by
  Trivy; the runner passes no extra flag for it.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.enums import FindingSource, EvidenceType
from core.models import Finding
from shared.file_utils import detect_language

logger = logging.getLogger(__name__)


DEFAULT_DB_REPOSITORY = "ghcr.io/aquasecurity/trivy-db:2"
DEFAULT_JAVA_DB_REPOSITORY = "ghcr.io/aquasecurity/trivy-java-db:1"


# --------------------------------------------------------------------
# Executable discovery
# --------------------------------------------------------------------
def find_trivy() -> Optional[List[str]]:
    """Locate the Trivy CLI. Returns a command list or None."""
    exe = shutil.which("trivy")
    if exe:
        return [exe]

    if os.name == "nt":
        candidates = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Trivy" / "trivy.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Trivy" / "trivy.exe",
            Path(os.environ.get("USERPROFILE", "")) / "scoop" / "shims"
            / "trivy.exe",
            Path("C:/ProgramData/chocolatey/bin/trivy.exe"),
        ]
        winget_root = (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Microsoft" / "WinGet" / "Packages"
        )
        if winget_root.exists():
            try:
                for p in winget_root.rglob("trivy.exe"):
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
            Path("/usr/local/bin/trivy"),
            Path("/usr/bin/trivy"),
            Path.home() / ".local" / "bin" / "trivy",
        ):
            if p.exists():
                return [str(p)]
    return None


def trivy_install_help() -> str:
    return (
        "Trivy CLI not found. Install with:\n"
        "  winget install AquaSecurity.Trivy\n"
        "  brew install trivy\n"
        "  sudo apt install trivy"
    )


# --------------------------------------------------------------------
# Severity normalizer
# --------------------------------------------------------------------
_TRIVY_SEV = {
    "CRITICAL": "CRITICAL", "HIGH": "HIGH",
    "MEDIUM": "MEDIUM", "LOW": "LOW", "UNKNOWN": "UNKNOWN",
}


def _normalize_severity(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    return _TRIVY_SEV.get(str(value).strip().upper(), "UNKNOWN")


# --------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------
class TrivyRunner:
    """Runs Trivy for SCA (dependency CVEs) and Secrets.

    Construct once per scan. ``scan_mode`` selects ``fs`` or
    ``sbom``; every other parameter applies to both modes.
    """

    name = "trivy"

    def __init__(
        self,
        scanners: Optional[List[str]] = None,
        severity: Optional[List[str]] = None,
        ignore_unfixed: bool = False,
        detection_priority: str = "precise",
        config_file: str = "",
        scan_timeout: int = 1800,
        skip_dirs: Optional[List[str]] = None,
        db_repository: str = DEFAULT_DB_REPOSITORY,
        java_db_repository: str = DEFAULT_JAVA_DB_REPOSITORY,
        offline_scan: bool = True,
        scan_mode: str = "fs",
        airgap: bool = False,
    ) -> None:
        self.scan_mode = (scan_mode or "fs").strip().lower()
        if self.scan_mode not in ("fs", "sbom", "image"):
            raise ValueError(
                f"scan_mode must be 'fs', 'sbom' or 'image', got {scan_mode!r}"
            )

        self.scanners = [
            s.lower() for s in (scanners or ["vuln", "secret"])
        ]
        self.severity = [s.upper() for s in (
            severity or ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        )]
        self.ignore_unfixed = ignore_unfixed
        self.detection_priority = (
            str(detection_priority or "").strip().lower()
        )
        self.config_file = str(config_file or "").strip()
        self.scan_timeout = scan_timeout
        self.skip_dirs = skip_dirs or []
        self.db_repository = db_repository or DEFAULT_DB_REPOSITORY
        self.java_db_repository = (
            java_db_repository or DEFAULT_JAVA_DB_REPOSITORY
        )
        self.offline_scan = offline_scan
        self.last_components: List[Dict[str, Any]] = []
        self.airgap = airgap

        self._trivy_cmd = find_trivy()
        if not self._trivy_cmd:
            raise RuntimeError(trivy_install_help())

    @classmethod
    def is_available(cls) -> bool:
        return find_trivy() is not None

    # ----------------------------------------------------------------
    def _build_cmd(self, target: str) -> List[str]:
        cmd = list(self._trivy_cmd)
        cmd.append(self.scan_mode)  # "fs" | "sbom"
        cmd.extend([
            "--format", "json", "--quiet",
            "--scanners", ",".join(self.scanners),
            "--severity", ",".join(self.severity),
        ])
        if self.ignore_unfixed:
            cmd.append("--ignore-unfixed")
        if self.detection_priority:
            cmd.extend([
                "--detection-priority", self.detection_priority,
            ])
        if self.config_file:
            cmd.extend(["--config", self.config_file])
        if self.offline_scan or self.airgap:
            cmd.append("--offline-scan")
        if self.scan_mode in ("fs", "image"):
            cmd.append("--list-all-pkgs")
        if self.scan_mode == "fs":
            # --skip-dirs is a filesystem flag; not applicable to sbom/image.
            for d in self.skip_dirs:
                cmd.extend(["--skip-dirs", d])
        if self.scan_mode == "image" and str(target).lower().endswith(".tar"):
            cmd.append("--input")
        cmd.append(target)
        return cmd

    def _build_env(self) -> Dict[str, str]:
        env = os.environ.copy()
        if self.db_repository:
            env["TRIVY_DB_REPOSITORY"] = self.db_repository
        if self.java_db_repository:
            env["TRIVY_JAVA_DB_REPOSITORY"] = self.java_db_repository
        return env

    # ----------------------------------------------------------------
    def _execute(self, target: str) -> Optional[Dict[str, Any]]:
        """Run Trivy and return the parsed JSON output.

        Returns None on failure. The parser is mode-agnostic — the
        top-level shape is identical between ``trivy fs`` and
        ``trivy sbom``.
        """
        if self.scan_mode != "image" and not Path(target).exists():
            raise FileNotFoundError(
                f"Trivy target does not exist: {target}"
            )

        cmd = self._build_cmd(target)
        env = self._build_env()
        logger.info("Running: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=self.scan_timeout, shell=False, env=env,
            )
        except subprocess.TimeoutExpired:
            logger.error("Trivy timed out after %ds", self.scan_timeout)
            return None
        except FileNotFoundError as e:
            raise RuntimeError(trivy_install_help()) from e

        if result.returncode != 0:
            stderr = (result.stderr or "")[:2000]
            logger.error(
                "Trivy exited %d. stderr: %s",
                result.returncode, stderr,
            )
            low = stderr.lower()
            if "429" in low and "maven" in low:
                logger.error(
                    "Hint: Maven Central rate-limited. Populate local "
                    "cache with `mvn dependency:resolve`."
                )
            elif "mirror.gcr.io" in low or "no such host" in low:
                logger.error(
                    "Hint: set sca.db_repository to ghcr.io mirror."
                )
            # If the exit was caused by --detection-priority not being
            # recognized (Trivy < 0.55), retry without it once.
            if (
                self.detection_priority
                and "--detection-priority" in " ".join(cmd)
                and (
                    "unknown flag" in low
                    or "unknown shorthand" in low
                )
            ):
                logger.warning(
                    "Trivy does not support --detection-priority; "
                    "retrying without it."
                )
                self.detection_priority = ""
                return self._execute(target)
            return None

        if not (result.stdout or "").strip():
            logger.warning("Trivy produced no JSON output")
            return None

        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as e:
            logger.error("Failed to parse Trivy JSON: %s", e)
            return None

    # ----------------------------------------------------------------
    def run(self, target: str) -> List[Finding]:
        """Run Trivy and return unified Finding objects.

        Used by SAST and by ``DastScaRunner`` (source-mode DAST).
        """
        data = self._execute(target)
        if data is None:
            return []
        from shared.sbom import extract_components
        self.last_components = extract_components(data)

        findings: List[Finding] = []
        findings.extend(self._parse_vulns(data))
        findings.extend(self._parse_secrets(data))
        findings.extend(self._parse_licenses(data))

        dist: Dict[str, int] = {}
        for f in findings:
            dist[f.severity] = dist.get(f.severity, 0) + 1
        logger.info(
            "Trivy produced %d findings. Severity: %s",
            len(findings), dist,
        )
        return findings

    # ----------------------------------------------------------------
    def run_as_dicts(
        self, target: str,
    ) -> Dict[Tuple[str, str], List[dict]]:
        """Run Trivy and return OSV-shaped vuln dicts.

        Keyed by ``(package_lower, installed_version)``. Values are
        lists of dicts in the same shape ``build_findings`` in
        ``dast.sca.osv_client`` consumes — so callers do not need
        to transform the output.

        Used by the DAST client-library cascade. Only vulnerabilities
        are returned; secrets are not applicable to an SBOM.
        """
        data = self._execute(target)
        if data is None:
            return {}
        return self._extract_vulns_dict(data)

    # ----------------------------------------------------------------
    def _extract_vulns_dict(
        self, data: Dict[str, Any],
    ) -> Dict[Tuple[str, str], List[dict]]:
        """Group vulnerabilities by (package, version) in OSV shape."""
        results: Dict[Tuple[str, str], List[dict]] = {}

        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                pkg = str(vuln.get("PkgName") or "").lower()
                ver = str(vuln.get("InstalledVersion") or "")
                if not pkg or not ver:
                    continue

                vid = vuln.get("VulnerabilityID", "") or ""
                title = vuln.get("Title", "") or vid
                desc = vuln.get("Description", "") or ""
                sev = vuln.get("Severity", "") or ""
                fixed = (
                    vuln.get("FixedVersion", "")
                    or "no fix available"
                )

                refs = vuln.get("References", []) or []
                if isinstance(refs, str):
                    refs = [refs]

                cwe_list: List[str] = []
                for c in vuln.get("CweIDs", []) or []:
                    m = re.search(
                        r"CWE-\d+", str(c), re.IGNORECASE,
                    )
                    if m:
                        cwe_list.append(m.group(0).upper())

                # CVSS: Trivy nests the score inside a per-source map.
                cvss_score: Optional[str] = None
                cvss_data = vuln.get("CVSS") or {}
                for source_data in cvss_data.values():
                    if not isinstance(source_data, dict):
                        continue
                    for key in ("V3Score", "V2Score"):
                        if source_data.get(key):
                            cvss_score = str(source_data[key])
                            break
                    if cvss_score:
                        break

                results.setdefault((pkg, ver), []).append({
                    "id": vid,
                    "aliases": [vid] if vid else [],
                    "summary": title,
                    "details": desc[:500],
                    "severity": (
                        [{"type": "CVSS_V3", "score": cvss_score}]
                        if cvss_score else []
                    ),
                    "database_specific": {"severity": sev},
                    "affected": [{
                        "package": {"name": pkg, "ecosystem": "npm"},
                        "ranges": [{"events": [{"fixed": fixed}]}],
                    }],
                    "references": [
                        {"url": str(r)} for r in refs
                    ][:5],
                    "cwe_ids": cwe_list,
                })

        return results

    # ----------------------------------------------------------------
    def _parse_vulns(self, data: Dict[str, Any]) -> List[Finding]:
        out: List[Finding] = []
        for result in data.get("Results", []):
            target_file = result.get("Target", "")
            pkg_type = result.get("Type", "").lower()
            lang = self._ecosystem_to_language(pkg_type)

            for vuln in result.get("Vulnerabilities", []) or []:
                vid = vuln.get("VulnerabilityID", "unknown")
                pkg = vuln.get("PkgName", "unknown")
                installed = vuln.get("InstalledVersion", "")
                fixed = vuln.get("FixedVersion", "") or "no fix available"
                title = vuln.get("Title", "") or vid
                desc = vuln.get("Description", "") or ""
                sev = _normalize_severity(vuln.get("Severity"))

                cwe: List[str] = []
                for c in vuln.get("CweIDs", []) or []:
                    m = re.search(r"CWE-\d+", str(c), re.IGNORECASE)
                    if m:
                        cwe.append(m.group(0).upper())

                refs = vuln.get("References", []) or []
                if isinstance(refs, str):
                    refs = [refs]

                snippet = (
                    f"Package: {pkg}\n"
                    f"Installed version: {installed}\n"
                    f"Fixed in: {fixed}\n"
                    f"Dependency file: {target_file}\n"
                    f"Vulnerability: {vid}"
                )
                message = (
                    f"[SCA] {title} in {pkg}@{installed} ({vid}). "
                    f"Fix: upgrade to {fixed}. {desc[:300]}"
                )

                out.append(Finding(
                    source=FindingSource.SCA.value,
                    rule_id=f"SCA:{vid}",
                    category="Dependency",
                    file_path=target_file,
                    start_line=0,
                    end_line=0,
                    severity=sev,
                    cwe=cwe,
                    owasp=[],
                    description=message,
                    evidence=snippet,
                    evidence_type=EvidenceType.STATIC.value,
                    code_snippet=snippet,
                    references=[str(r) for r in refs],
                    reasoning="",
                ))
        return out


    def _parse_licenses(self, data: Dict[str, Any]) -> List[Finding]:
        out: List[Finding] = []
        for result in data.get("Results", []) or []:
            if str(result.get("Class", "")).lower() != "license":
                continue
            target_file = result.get("Target", "")
            for lic in result.get("Licenses", []) or []:
                name = lic.get("Name", "unknown")
                category = str(lic.get("Category", "unknown")).lower()
                severity = "HIGH" if category == "forbidden" else "MEDIUM"
                snippet = f"License: {name}\nCategory: {category}\nFile: {target_file}"
                out.append(Finding(
                    source=FindingSource.SCA.value,
                    rule_id=f"LICENSE:{name}",
                    category="License",
                    file_path=target_file,
                    severity=severity,
                    cwe=[],
                    owasp=[],
                    description=f"[LICENSE] {name} ({category}) in {target_file}",
                    evidence=snippet,
                    evidence_type=EvidenceType.STATIC.value,
                    code_snippet=snippet,
                    references=[],
                    reasoning="",
                ))
        return out

    # ----------------------------------------------------------------
    def _parse_secrets(self, data: Dict[str, Any]) -> List[Finding]:
        out: List[Finding] = []
        for result in data.get("Results", []):
            target_file = result.get("Target", "")
            lang = (detect_language(target_file) or "unknown").lower()

            for secret in result.get("Secrets", []) or []:
                rule_id = secret.get("RuleID", "secret")
                title = secret.get("Title", rule_id)
                sev = _normalize_severity(secret.get("Severity", "HIGH"))
                start = secret.get("StartLine", 0)
                end = secret.get("EndLine", start)
                match = secret.get("Match", "")
                redacted = self._redact_secret(match)

                snippet = f"Line {start}: {redacted}"
                message = (
                    f"[SECRET] {title} detected in {target_file} at "
                    f"line {start}. The value has been redacted."
                )

                out.append(Finding(
                    source=FindingSource.SECRET.value,
                    rule_id=f"SECRET:{rule_id}",
                    category="Secret",
                    file_path=target_file,
                    start_line=start,
                    end_line=end,
                    severity=sev,
                    cwe=["CWE-798"],
                    owasp=["A07:2021"],
                    description=message,
                    evidence=snippet,
                    evidence_type=EvidenceType.STATIC.value,
                    code_snippet=snippet,
                    references=[
                        "https://cwe.mitre.org/data/definitions/798.html",
                    ],
                    reasoning="",
                ))
        return out

    # ----------------------------------------------------------------
    @staticmethod
    def _redact_secret(value: str) -> str:
        """Keep first/last 2 chars, mask the middle."""
        if not value:
            return "<redacted>"
        if len(value) <= 6:
            return "*" * len(value)
        return value[:2] + ("*" * (len(value) - 4)) + value[-2:]

    @staticmethod
    def _ecosystem_to_language(pkg_type: str) -> str:
        mapping = {
            "nuget": "csharp", "npm": "javascript",
            "yarn": "javascript", "pnpm": "javascript",
            "pip": "python", "poetry": "python",
            "pipenv": "python", "gem": "ruby",
            "bundler": "ruby", "cargo": "rust",
            "gomod": "go", "maven": "java",
            "gradle": "java", "composer": "php",
            "pub": "dart", "conan": "cpp",
        }
        return mapping.get(pkg_type, pkg_type or "unknown")