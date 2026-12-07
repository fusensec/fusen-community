"""NVD (National Vulnerability Database) client.

Last-resort vulnerability source. Queried only when both OSV and
Retire.js return empty for a library.

Rate limits
-----------
  * Without an API key: 5 requests per 30 seconds
  * With an API key:   50 requests per 30 seconds

The client serializes requests and sleeps between them to respect
the limit. Responses are cached on disk (default 7-day TTL) so
repeat scans do not re-query.

Cache format
------------
Values are stored in a sentinel wrapper ``{"__nvd_cache__": true,
"value": <value>}``. This lets us cache ``None`` (a negative
result, e.g. "no CVE for this CPE") distinctly from a cache miss.
Without the wrapper, ``json.loads("null")`` returns ``None``, which
``_cache_get`` cannot distinguish from "not present", so negative
lookups are re-issued on every scan.

Legacy entries (written before the sentinel was introduced) are
read as-is, so an existing cache directory keeps working.

CPE vendor names differ from display names. Prototype.js is
registered under CPE vendor ``prototypejs``, not ``prototype``.
The map below bridges common mismatches.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_CACHE_SENTINEL = "__nvd_cache__"


# Display name -> NVD CPE vendor name. Only entries that differ
# need to be listed.
_CPE_VENDOR_MAP = {
    "prototype": "prototypejs",
    "scriptaculous": "scriptaculous",
    "mootools": "mootools",
    "jquery-ui": "jquery_ui",
    "jquery-migrate": "jquery",
}


class NvdClient:
    """Rate-limited NVD API client with disk caching."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        timeout: float = 20.0,
        cache_dir: str = "./.dast_sca_cache/nvd",
        cache_ttl_hours: float = 168.0,
    ) -> None:
        self.api_key = (api_key or "").strip() or None
        self.timeout = timeout
        self._last_request: float = 0.0
        # 5 req / 30s without key, 50 req / 30s with key.
        self._min_interval = 6.0 if not self.api_key else 0.6

        self.cache_dir = Path(cache_dir) if cache_dir else None
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_ttl = cache_ttl_hours * 3600

    # ----------------------------------------------------------------
    # Public queries
    # ----------------------------------------------------------------
    def query_cpe(
        self,
        library: str,
        version: str,
    ) -> List[dict]:
        """Search NVD by CPE for a library+version.

        Returns a list of vulnerability dicts in OSV shape.
        """
        vendor = _CPE_VENDOR_MAP.get(library.lower(), library.lower())
        product = library.lower()
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"

        cache_key = f"cpe__{cpe}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        data = self._request({"cpeName": cpe})
        if not data:
            self._cache_put(cache_key, [])
            return []

        out: List[dict] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            summary = _extract_description(cve)
            cvss, severity = _extract_cvss(cve)
            refs = [
                r.get("url") for r in (cve.get("references", []) or [])
                if r.get("url")
            ][:5]

            out.append({
                "id": cve_id,
                "aliases": [cve_id],
                "summary": summary,
                "severity": [{
                    "type": "CVSS_V3",
                    "score": cvss,
                }] if cvss else [],
                "database_specific": {
                    "severity": severity,
                },
                "affected": [{
                    "package": {
                        "name": library,
                        "ecosystem": "npm",
                    },
                    "ranges": [{
                        "events": [{
                            "fixed": "see NVD references",
                        }],
                    }],
                }],
                "references": [{"url": u} for u in refs],
            })

        self._cache_put(cache_key, out)
        return out

    def query_cve(self, cve_id: str) -> Optional[dict]:
        """Fetch a single CVE by ID."""
        cache_key = f"cve__{cve_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            # A miss is cached as ``None`` and should short-circuit.
            return cached if cached else None

        data = self._request({"cveId": cve_id})
        if not data:
            self._cache_put(cache_key, None)
            return None
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            self._cache_put(cache_key, None)
            return None
        cve = vulns[0].get("cve", {})
        self._cache_put(cache_key, cve)
        return cve

    # ----------------------------------------------------------------
    # HTTP
    # ----------------------------------------------------------------
    def _request(self, params: Dict[str, str]) -> Optional[dict]:
        self._throttle()
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            r = httpx.get(
                NVD_BASE,
                params=params,
                headers=headers,
                timeout=self.timeout,
            )
            r.raise_for_status()
            return r.json()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 403:
                logger.error(
                    "NVD rejected the API key (HTTP 403). "
                    "Check config: client_libraries.nvd_api_key",
                )
            elif e.response.status_code == 429:
                logger.warning(
                    "NVD rate limit hit (HTTP 429). "
                    "Consider adding an API key.",
                )
            else:
                logger.debug(
                    "NVD HTTP %d: %s", e.response.status_code, e,
                )
            return None
        except Exception as e:
            logger.debug("NVD query failed: %s", e)
            return None

    def _throttle(self) -> None:
        elapsed = time.time() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.time()

    # ----------------------------------------------------------------
    # Cache
    # ----------------------------------------------------------------
    def _cache_path(self, key: str) -> Optional[Path]:
        if not self.cache_dir:
            return None
        h = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        return self.cache_dir / f"{h}.json"

    def _cache_get(self, key: str):
        """Return the cached value, or ``None`` on a miss.

        Distinguishing "cached None" from "not cached" is the reason
        for the sentinel wrapper. A legacy bare value is returned
        as-is; the sentinel is only used for newly written entries.
        """
        p = self._cache_path(key)
        if not p or not p.exists():
            return None
        try:
            age = time.time() - p.stat().st_mtime
            if age > self.cache_ttl:
                return None
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
        if isinstance(raw, dict) and raw.get(_CACHE_SENTINEL):
            return raw.get("value")
        return raw

    def _cache_put(self, key: str, value) -> None:
        p = self._cache_path(key)
        if not p:
            return
        try:
            p.write_text(
                json.dumps(
                    {_CACHE_SENTINEL: True, "value": value},
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass


# ====================================================================
# Parsers
# ====================================================================
def _extract_description(cve: dict) -> str:
    for d in cve.get("descriptions", []) or []:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _extract_cvss(cve: dict) -> tuple:
    """Return (score_string, severity_label)."""
    metrics = cve.get("metrics", {}) or {}

    for key, sev_field in (
        ("cvssMetricV31", "baseSeverity"),
        ("cvssMetricV30", "baseSeverity"),
        ("cvssMetricV2", "baseSeverity"),
    ):
        entries = metrics.get(key) or []
        for entry in entries:
            cvss_data = entry.get("cvssData", {}) or {}
            score = cvss_data.get("baseScore")
            if score is None:
                continue
            severity = (
                entry.get(sev_field)
                or cvss_data.get("baseSeverity")
                or ""
            ).upper()
            if severity == "MODERATE":
                severity = "MEDIUM"
            return (str(score), severity)

    return ("", "")