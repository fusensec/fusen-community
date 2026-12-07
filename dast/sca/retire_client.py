"""Retire.js vulnerability database client.

Retire.js maintains a curated JSON database of client-side
JavaScript library vulnerabilities. Unlike OSV, it covers legacy
libraries that predate npm — Prototype.js, Scriptaculous,
Mootools, older jQuery, and 300+ others.

Loading model
-------------
The DB JSON is baked into the worker image at build time
(``/app/data/retire_db.json``). ``_load()`` prefers a fresh file
from ``cache_path`` and only attempts a download when the file's
mtime is older than ``ttl_hours``.

Air-gap behaviour
-----------------
``_download()`` fails silently in air-gap. When that happens,
``_load()`` falls back to the existing file and **resets its
mtime** so the next scan does not re-attempt the download. This
gives the operator a quiet, working scan with the baked DB until
they rebuild the image.

Failure modes
-------------
* File present, DB is fresh              → load from file, no network.
* File present, TTL expired, download OK → new DB, mtime updated.
* File present, TTL expired, download KO → old DB, mtime reset,
                                            WARNING logged.
* File present, TTL expired, file corrupt→ ERROR logged, Retire
                                            disabled for this scan.
* File missing, download KO              → ERROR logged, Retire
                                            disabled for this run.

Database format (per library entry):
  {
    "vulnerabilities": [
      {
        "below": "1.7.3",
        "atOrAbove": "1.6.0",
        "severity": "high",
        "cwe": ["CWE-400"],
        "identifiers": {"CVE": ["CVE-2020-27511"]},
        "summary": "..."
      }
    ]
  }
"""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


RETIRE_DB_URL = (
    "https://raw.githubusercontent.com/RetireJS/retire.js/"
    "master/repository/jsrepository.json"
)


class RetireClient:
    """Loads and queries the Retire.js vulnerability database."""

    def __init__(
        self,
        cache_path: str = "./.dast_sca_cache/retire_db.json",
        ttl_hours: float = 168.0,
        download_timeout: float = 30.0,
        offline: bool = False,
    ) -> None:
        self.cache_path = Path(cache_path)
        self.ttl_hours = ttl_hours
        self.download_timeout = download_timeout
        self.offline = offline
        self._db: Dict = {}
        self._load()

    # ----------------------------------------------------------------
    def _load(self) -> None:
        """Load from disk if fresh. On TTL expiry, try download; on
        failure, use the existing file and reset its mtime so the
        next scan does not re-attempt.

        A missing file plus a failed download is a loud error — in
        air-gap, the file should have been baked into the image at
        build time. Silence here would produce a scan with zero
        library findings and no indication why.
        """
        file_exists = self.cache_path.exists()

        # --- Fast path: file is fresh ---------------------------
        if file_exists:
            try:
                age = time.time() - self.cache_path.stat().st_mtime
                if age < self.ttl_hours * 3600:
                    self._db = json.loads(
                        self.cache_path.read_text(encoding="utf-8"),
                    )
                    logger.debug(
                        "Retire.js DB loaded from cache (%d entries)",
                        len(self._db),
                    )
                    return
            except Exception as e:
                logger.debug("Retire cache read failed: %s", e)
                # Fall through to refresh.

        # --- TTL expired or file missing -----------------------
        if self.offline:
            # Air-gap: NEVER reach out to the network. Use the baked /
            # existing file only. A stale file is still usable — warn
            # and load it; a missing file falls through to the loud
            # error below, which disables Retire for this run.
            if file_exists:
                try:
                    self._db = json.loads(
                        self.cache_path.read_text(encoding="utf-8"),
                    )
                    logger.warning(
                        "Retire.js DB is stale but offline mode is "
                        "active; using existing DB (%d entries) "
                        "without downloading. Rebuild the image to "
                        "refresh.",
                        len(self._db),
                    )
                except Exception as e:
                    logger.error(
                        "Retire.js DB unreadable at %s: %s. "
                        "Retire.js disabled for this scan.",
                        self.cache_path, e,
                    )
                    self._db = {}
                return
        else:
            if self._download():
                return

            # --- Refresh failed ---------------------------------
            if file_exists:
                # Use the existing DB and reset mtime so we do not
                # re-attempt the download on every scan. The reset
                # survives for the life of the container; a container
                # restart reverts mtime to the image layer, which just
                # means one more download attempt per container cycle.
                try:
                    self._db = json.loads(
                        self.cache_path.read_text(encoding="utf-8"),
                    )
                    try:
                        os.utime(self.cache_path, None)
                    except OSError as e:
                        logger.debug(
                            "Could not reset Retire.js DB mtime: %s", e,
                        )
                    logger.warning(
                        "Retire.js refresh failed; using existing "
                        "DB (%d entries) and resetting TTL to %d "
                        "hours. In air-gapped deployments this is "
                        "expected — rebuild the image to refresh.",
                        len(self._db), self.ttl_hours,
                    )
                    return
                except Exception as e:
                    logger.error(
                        "Retire.js DB unreadable at %s: %s. "
                        "Retire.js disabled for this scan.",
                        self.cache_path, e,
                    )
                    self._db = {}
                    return

        # --- No file and no download ---------------------------
        logger.error(
            "Retire.js DB missing at %s and download failed. "
            "Retire.js disabled for this run. In air-gapped "
            "deployments this means the image was built "
            "without the DB — rebuild the image to fix.",
            self.cache_path,
        )
        self._db = {}

    def _download(self) -> bool:
        """Download the database and cache it. Returns True on success."""
        try:
            logger.debug("Downloading Retire.js database...")
            r = httpx.get(RETIRE_DB_URL, timeout=self.download_timeout)
            r.raise_for_status()
            self._db = r.json()
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(self._db), encoding="utf-8",
            )
            logger.debug(
                "Retire.js DB downloaded (%d entries)", len(self._db),
            )
            return True
        except Exception as e:
            logger.debug("Retire.js download failed: %s", e)
            return False

    # ----------------------------------------------------------------
    def query(self, library: str, version: str) -> List[dict]:
        """Return vulnerability dicts for ``(library, version)``.

        Results are normalized to OSV shape so they flow through
        the existing finding builder.
        """
        if not self._db:
            return []

        entry = self._find_entry(library)
        if not entry:
            return []

        out: List[dict] = []
        for v in entry.get("vulnerabilities", []):
            if not self._matches(v, version):
                continue

            ids = v.get("identifiers", {}) or {}
            cves = ids.get("CVE") or []
            if isinstance(cves, str):
                cves = [cves]
            if not cves:
                ghsa = ids.get("githubID") or ids.get("GHSA")
                if ghsa:
                    cves = [ghsa]
            if not cves:
                continue

            out.append({
                "id": cves[0],
                "aliases": cves,
                "summary": (
                    v.get("summary")
                    or v.get("description")
                    or ""
                ),
                "severity": [{
                    "type": "CVSS_V3",
                    "score": _severity_to_cvss(
                        v.get("severity", ""),
                    ),
                }],
                "affected": [{
                    "package": {
                        "name": library,
                        "ecosystem": "npm",
                    },
                    "ranges": [{
                        "events": [{
                            "fixed": v.get("below") or "no fix available",
                        }],
                    }],
                }],
            })
        return out

    # ----------------------------------------------------------------
    def _find_entry(self, library: str) -> Optional[dict]:
        """Find a library entry in the Retire.js DB by name."""
        key = library.lower()
        if key in self._db:
            return self._db[key]
        # Try common variants.
        for variant in (
            key.replace(".js", ""),
            key + "js",
            key + ".js",
        ):
            if variant in self._db:
                return self._db[variant]
        # Retire.js keys can be full paths. Match by basename.
        for db_key in self._db:
            if db_key.lower().endswith(key):
                return self._db[db_key]
        return None

    # ----------------------------------------------------------------
    @staticmethod
    def _matches(vuln: dict, version: str) -> bool:
        """Return True if ``version`` falls in the vulnerable range."""
        below = vuln.get("below")
        at_or_above = vuln.get("atOrAbove")

        if below and not _lt(version, below):
            return False
        if at_or_above and not _gte(version, at_or_above):
            return False
        return bool(below or at_or_above)


# ====================================================================
# Version comparison helpers
# ====================================================================
def _parse_version(v: str) -> tuple:
    parts = []
    for p in str(v).split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _lt(a: str, b: str) -> bool:
    return _parse_version(a) < _parse_version(b)


def _gte(a: str, b: str) -> bool:
    return _parse_version(a) >= _parse_version(b)


def _severity_to_cvss(sev: str) -> str:
    return {
        "critical": "9.8",
        "high": "7.5",
        "medium": "5.5",
        "low": "3.0",
    }.get((sev or "").lower(), "0.0")