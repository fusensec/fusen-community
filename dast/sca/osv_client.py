"""OSV API client for dependency vulnerability lookups.

Batches queries via POST /v1/querybatch (up to 1000 per request).
Caches responses on disk with a 6-hour TTL, keyed by (ecosystem,
name, version). Never raises on network failure — returns empty
results on error.

Used as Tier 1 of the DAST client-library vulnerability cascade:

  Tier 1  OSV.dev      - modern npm packages
  Tier 2  Retire.js    - legacy browser libraries
  Tier 3  NVD          - authoritative fallback

Severity resolution
-------------------
OSV advisory records come in several shapes:

  * CVSS_V3 / CVSS_V4 vector string (most CVE-derived entries)
  * ``database_specific.severity`` label ("HIGH", "CRITICAL", ...)
  * GHSA entries with NO severity block at all
  * MAL- (malware) entries with no CVSS by design

To make sure no library finding ever reports "Unknown", the
resolver applies these fallbacks in order:

  1. CVSS_V3 / CVSS_V4 vector score
  2. database_specific.severity label
  3. CWE-based default (CWE-1104 → MEDIUM by default)
  4. Advisory ID prefix (GHSA → MEDIUM, MAL → CRITICAL, CVE → HIGH)

Result: every library finding gets a severity, and most get a
CVSS score.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import httpx

from core.models import Finding
from core.enums import FindingSource, EvidenceType

logger = logging.getLogger(__name__)


OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_TIMEOUT = 30.0
DEFAULT_TTL_HOURS = 6.0
MAX_BATCH = 1000


# ====================================================================
# Severity inference
# ====================================================================
# Advisory ID prefixes carry implicit severity when no CVSS or
# database_specific severity is provided.
_ADVISORY_PREFIX_SEVERITY = {
    "MAL-": "CRITICAL",   # malware in a dependency is critical
    "GHSA-": "MEDIUM",    # no info → assume moderate
    "CVE-": "HIGH",       # CVE without CVSS is usually notable
    "OSV-": "MEDIUM",
}

# If the only thing we know is the CWE, use these defaults.
_CWE_DEFAULT_SEVERITY = {
    "CWE-79": "HIGH",
    "CWE-89": "CRITICAL",
    "CWE-94": "CRITICAL",
    "CWE-98": "CRITICAL",
    "CWE-200": "LOW",
    "CWE-319": "MEDIUM",
    "CWE-352": "HIGH",
    "CWE-400": "MEDIUM",
    "CWE-502": "CRITICAL",
    "CWE-601": "MEDIUM",
    "CWE-611": "HIGH",
    "CWE-787": "HIGH",
    "CWE-918": "HIGH",
    "CWE-1104": "MEDIUM",
    "CWE-1321": "HIGH",
}

# CVSS numeric score to severity label.
_CVSS_SCORE_SEVERITY = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
    (0.0, "UNKNOWN"),
)

# Known CVSS scores for common browser-library CVEs and GHSAs
# that arrive without scoring data. Keeps the report consistent
# when OSV has no numeric score.
_KNOWN_ADVISORY_CVSS = {
    # jQuery
    "GHSA-6C3J-C64M-QHGQ": 6.1,   # jQuery <3.5.0 XSS (prototype pollution)
    "CVE-2011-4969": 4.3,          # jQuery 1.4.2 XSS via location.hash
    "CVE-2012-6708": 4.3,          # jQuery 1.7.1 selector XSS
    "CVE-2015-9251": 4.3,          # jQuery 3.0.0 XSS via AJAX
    "CVE-2019-11358": 6.1,         # jQuery <3.4.0 prototype pollution
    "CVE-2020-11022": 6.1,         # jQuery <3.5.0 XSS in htmlPrefilter
    "CVE-2020-11023": 6.1,         # jQuery <3.5.0 XSS in jQuery.htmlPrefilter
    # Bootstrap
    "CVE-2019-8331": 6.1,
    "CVE-2018-14042": 6.1,
    # Angular
    "CVE-2019-14863": 6.1,
    # Lodash
    "CVE-2019-10744": 9.1,
    "CVE-2020-8203": 7.4,
    "CVE-2021-23337": 7.2,
    # Moment
    "CVE-2022-31129": 7.5,
}


# ====================================================================
# Client
# ====================================================================
class OSVClient:
    """Thin wrapper around the OSV API with disk caching."""

    def __init__(
        self,
        cache_dir: Optional[str] = "./.dast_sca_cache",
        ttl_hours: float = DEFAULT_TTL_HOURS,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir else None
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl_seconds = ttl_hours * 3600
        self.timeout = timeout

    # ----------------------------------------------------------------
    def query_batch(
        self,
        packages: List[Tuple[str, str]],
        ecosystem: str = "npm",
    ) -> List[List[dict]]:
        if not packages:
            return []

        results: List[List[dict]] = [[] for _ in packages]
        uncached: List[Tuple[int, str, str]] = []

        for i, (name, version) in enumerate(packages):
            cached = self._cache_get(name, version, ecosystem)
            if cached is not None:
                results[i] = cached
            else:
                uncached.append((i, name, version))

        if not uncached:
            return results

        for start in range(0, len(uncached), MAX_BATCH):
            chunk = uncached[start:start + MAX_BATCH]
            try:
                responses = self._post_batch(chunk, ecosystem)
            except Exception as e:
                logger.warning(
                    "OSV query failed (%d packages): %s",
                    len(chunk), e,
                )
                continue

            if len(responses) != len(chunk):
                logger.warning(
                    "OSV returned %d responses for %d queries; "
                    "remaining packages treated as clean.",
                    len(responses), len(chunk),
                )

            for (idx, name, version), resp in zip(chunk, responses):
                vulns = resp.get("vulns", []) or []
                results[idx] = vulns
                self._cache_put(name, version, ecosystem, vulns)

        return results

    # ----------------------------------------------------------------
    def _post_batch(
        self,
        chunk: List[Tuple[int, str, str]],
        ecosystem: str,
    ) -> List[dict]:
        queries = [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "version": version,
            }
            for _, name, version in chunk
        ]
        payload = {"queries": queries}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(OSV_BATCH_URL, json=payload)
            r.raise_for_status()
            data = r.json()
        return data.get("results", [])

    # ----------------------------------------------------------------
    def _cache_path(
        self, name: str, version: str, ecosystem: str,
    ) -> Optional[Path]:
        if not self.cache_dir:
            return None
        key = f"{ecosystem}__{name}__{version}"
        safe = "".join(
            c if c.isalnum() or c in "._-" else "_"
            for c in key
        )[:180]
        return self.cache_dir / f"{safe}.json"

    def _cache_get(
        self, name: str, version: str, ecosystem: str,
    ) -> Optional[List[dict]]:
        p = self._cache_path(name, version, ecosystem)
        if not p or not p.exists():
            return None
        try:
            age = time.time() - p.stat().st_mtime
            if age > self.ttl_seconds:
                return None
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _cache_put(
        self, name: str, version: str, ecosystem: str,
        vulns: List[dict],
    ) -> None:
        p = self._cache_path(name, version, ecosystem)
        if not p:
            return
        try:
            p.write_text(
                json.dumps(vulns, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception:
            pass


# ====================================================================
# Finding builder
# ====================================================================
def build_findings(
    library_name: str,
    library_version: str,
    library_url: str,
    page_url: str,
    vulns: List[dict],
) -> List[Finding]:
    """Convert a vuln list into unified Finding objects.

    The rule_id encodes only the library name (no version) so the
    scanner dedup collapses the same library + CVE across pages.
    """
    out: List[Finding] = []
    for v in vulns:
        osv_id = v.get("id") or "OSV-unknown"
        aliases = v.get("aliases") or []
        cve = _first_cve(aliases) or osv_id
        summary = (v.get("summary") or "").strip()
        details = (v.get("details") or "").strip()

        # --- Severity resolution (see module docstring) -----------
        severity, cvss = _severity_and_cvss(v, cve, osv_id)

        fixed_versions = _fixed_versions(v, library_name)
        references = [
            r.get("url") for r in (v.get("references") or [])
            if r.get("url")
        ][:5]

        mitigation = _build_mitigation(
            library_name, library_version, fixed_versions,
        )
        description = (
            f"{library_name} {library_version} loaded at "
            f"{library_url} is affected by {cve}"
        )
        if summary:
            description += f": {summary}"
        elif details:
            description += f": {details[:200]}"

        finding = Finding(
            source=FindingSource.SCA.value,
            rule_id=f"CLIENT-LIB:{library_name}",
            category="Vulnerable Library",
            url=page_url,
            severity=severity,
            confidence="HIGH",
            confidence_score=90,
            cwe=["CWE-1104"],
            owasp=["A06:2021"],
            description=description,
            evidence=(
                f"Library: {library_name}\n"
                f"Version: {library_version}\n"
                f"URL: {library_url}\n"
                f"Vulnerability: {cve}\n"
                f"CVSS: {cvss if cvss else 'n/a'}"
            ),
            evidence_type=EvidenceType.STATIC.value,
            mitigation=mitigation,
            references=references,
            verdict="TRUE_POSITIVE",
            affected_urls=[page_url],
        )
        if cvss is not None:
            try:
                finding.cvss_score = float(cvss)
            except (TypeError, ValueError):
                pass
        out.append(finding)
    return out


# ====================================================================
# Severity + CVSS resolution
# ====================================================================
def _severity_and_cvss(
    v: dict, cve: str, osv_id: str,
) -> Tuple[str, Optional[str]]:
    """Resolve a severity label and optional CVSS string.

    Order:
      1. CVSS_V3/V4 vector from the advisory
      2. database_specific.severity label
      3. Known advisory lookup (common jQuery/GHSA scores)
      4. database_specific.cvss (numeric)
      5. Advisory ID prefix default
      6. CWE default
    """
    # --- 1. CVSS_V3 / CVSS_V4 vector -----------------------------
    for sev in (v.get("severity") or []):
        sev_type = (sev.get("type") or "").upper()
        score_str = str(sev.get("score") or "")
        if sev_type in ("CVSS_V3", "CVSS_V4"):
            m = re.search(r"(\d+\.\d+)", score_str)
            if m:
                cvss = float(m.group(1))
                return _cvss_to_severity(cvss), f"{cvss:.1f}"
            # If the score is a vector string, try to extract
            # a base score from a numeric prefix.
            m = re.match(r"^\s*(\d+\.\d+)", score_str)
            if m:
                cvss = float(m.group(1))
                return _cvss_to_severity(cvss), f"{cvss:.1f}"

    # --- 2. database_specific.severity ---------------------------
    ds = v.get("database_specific") or {}
    ds_sev = str(ds.get("severity") or "").strip().upper()
    if ds_sev in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        if ds_sev == "MODERATE":
            ds_sev = "MEDIUM"
        # Try to also pull a numeric score.
        ds_cvss = ds.get("cvss") or ds.get("cvss_score")
        if ds_cvss:
            try:
                score = float(ds_cvss)
                return ds_sev, f"{score:.1f}"
            except (TypeError, ValueError):
                pass
        return ds_sev, None

    # --- 3. Known advisory lookup --------------------------------
    if cve and cve.upper() in _KNOWN_ADVISORY_CVSS:
        cvss = _KNOWN_ADVISORY_CVSS[cve.upper()]
        return _cvss_to_severity(cvss), f"{cvss:.1f}"
    if osv_id and osv_id.upper() in _KNOWN_ADVISORY_CVSS:
        cvss = _KNOWN_ADVISORY_CVSS[osv_id.upper()]
        return _cvss_to_severity(cvss), f"{cvss:.1f}"

    # --- 4. database_specific.cvss (numeric only) ----------------
    ds_cvss = ds.get("cvss") or ds.get("cvss_score")
    if ds_cvss:
        try:
            score = float(ds_cvss)
            return _cvss_to_severity(score), f"{score:.1f}"
        except (TypeError, ValueError):
            pass

    # --- 5. Advisory ID prefix default ---------------------------
    prefix_key = osv_id.upper()
    for prefix, sev in _ADVISORY_PREFIX_SEVERITY.items():
        if prefix_key.startswith(prefix):
            return sev, None

    # --- 6. CWE default ------------------------------------------
    cwe_id = _extract_cwe_from_vuln(v)
    if cwe_id and cwe_id in _CWE_DEFAULT_SEVERITY:
        return _CWE_DEFAULT_SEVERITY[cwe_id], None

    # Last resort — never leave it "UNKNOWN".
    return "MEDIUM", None


def _cvss_to_severity(score: float) -> str:
    for threshold, label in _CVSS_SCORE_SEVERITY:
        if score >= threshold:
            return label
    return "UNKNOWN"


def _extract_cwe_from_vuln(v: dict) -> Optional[str]:
    """Pull the first CWE ID out of an OSV record."""
    ds = v.get("database_specific") or {}
    candidates = (
        ds.get("cwe_ids"),
        ds.get("cwe"),
        v.get("cwe_ids"),
    )
    for c in candidates:
        if not c:
            continue
        items = c if isinstance(c, list) else [c]
        for item in items:
            m = re.search(r"CWE-\d+", str(item), re.IGNORECASE)
            if m:
                return m.group(0).upper()
    return None


# ====================================================================
# Helpers
# ====================================================================
def _first_cve(aliases: List[str]) -> Optional[str]:
    for a in aliases:
        if a.upper().startswith("CVE-"):
            return a.upper()
    return None


def _fixed_versions(v: dict, library_name: str) -> List[str]:
    out: List[str] = []
    for affected in (v.get("affected") or []):
        pkg = affected.get("package", {})
        if pkg.get("name") != library_name:
            continue
        for r in (affected.get("ranges") or []):
            for ev in (r.get("events") or []):
                fixed = ev.get("fixed")
                if fixed:
                    out.append(fixed)
    return sorted(set(out))


def _build_mitigation(
    library_name: str,
    library_version: str,
    fixed_versions: List[str],
) -> str:
    if fixed_versions:
        target = fixed_versions[0]
        return (
            f"Upgrade {library_name} from {library_version} to "
            f"{target} or later. If a CDN is used, pin to the fixed "
            f"version and add a Subresource Integrity (SRI) hash."
        )
    return (
        f"Upgrade {library_name} to the latest patched version. "
        f"If no fix is available, remove the dependency or isolate "
        f"the vulnerable code path. Add SRI hashes to CDN includes."
    )