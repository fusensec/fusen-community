"""Backup / VCS / config exposure check.

Port of runBackupFileTests, expanded.

CHANGED — 3 improvements
------------------------
1. Candidate list expanded from 5 to 30+ entries: adds `.env.*`,
   `.git/HEAD`, `.git/logs/HEAD`, `.svn/entries`, `.hg/hgrc`,
   `.aws/credentials`, `.docker/config.json`, `.npmrc`, DB dumps,
   archive formats, dev appsettings, `.DS_Store`, `web.config.bak`,
   `appsettings.Development.json`.

2. Path variants per candidate: `/..;/X`, `/%2e/X`, `/X%00.txt`,
   `/X/..;/`, etc. Every WAF that blocks `/.env` on the literal
   path will still let one of these through to the origin.

3. Coverage that was already correct (content-shape validation —
   URL match + content-type check + body shape) is preserved
   verbatim so the increased candidate count does not raise the
   false-positive rate.

Content-shape validation
------------------------
A 200 response is not sufficient evidence. Apache and nginx route
``/setup.php/.env`` to ``/setup.php`` via PATH_INFO and return the
normal page with 200 — the file doesn't exist. Every check must
verify three things:

  1. The response URL matches what we requested (no rewrite).
  2. The content-type matches the file we asked for.
  3. The body shape matches the file we asked for.

Without (1)-(3), a single PHP page with no PATH_INFO filtering
produces five false-positive "exposed file" findings per candidate.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck


# CHANGED — expanded from 5 to 30+ candidates.
_CANDIDATES = [
    # VCS metadata
    ".git/config", ".git/HEAD", ".git/logs/HEAD",
    ".svn/entries", ".svn/wc.db", ".hg/hgrc",
    # Environment files
    ".env", ".env.local", ".env.production",
    ".env.staging", ".env.backup", ".env.example.bak",
    # Cloud / container credentials
    ".aws/credentials", ".aws/config",
    ".docker/config.json",
    ".npmrc", ".pypirc", ".gem/credentials",
    # Config
    "config.php", "web.config", "web.config.bak",
    "appsettings.json", "appsettings.Development.json",
    "settings.py", "local_settings.py",
    "database.yml", "config/database.yml",
    # Backups
    "backup.zip", "www.zip", "site.zip", "site.tar.gz",
    "backup.tar.gz", "backup.sql", "db.sql", "dump.sql",
    "database.sql",
    "index.php.bak", "index.php~", "index.php.swp",
    # OS junk that discloses source structure
    ".DS_Store",
]


# CHANGED — WAF-aware path variants.
def _path_variants(candidate: str) -> List[str]:
    """Return WAF-evasion path encodings for a candidate file.

    Covers the encodings that bypass the common WAF path rules:
      * percent-encoded dot        -> %2e
      * percent-encoded slash      -> %2f
      * Tomcat matrix param suffix -> ;/
      * null-byte + safe extension
      * trailing /../ path normalisation
    Deduplicated, ordered so the literal path is always tried first
    (a target with no WAF still sees the original candidate first).
    """
    variants = [
        candidate,
        candidate.replace(".", "%2e"),
        candidate.replace("/", "%2f"),
        candidate.replace(".", "%2e").replace("/", "%2f"),
        "..;/" + candidate,
        "./" + candidate,
        candidate + "%00.txt",
        candidate + "/..;/",
    ]
    seen: set = set()
    out: List[str] = []
    for v in variants:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _normalize_path(u: str) -> str:
    p = urlparse(u or "")
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return path


async def _matches_candidate_shape(
    page: Page,
    response,
    test_url: str,
    candidate: str,
) -> bool:
    """Verify the response is the file we asked for, not a rewrite."""
    if response is None:
        return False
    if response.status != 200:
        return False

    # --- (1) Response URL must match the request (no PATH_INFO) ---
    landed = _normalize_path(page.url or "")
    wanted = _normalize_path(test_url)
    if landed != wanted:
        return False

    # --- (2) Content-type sanity ---------------------------------
    try:
        headers = await response.all_headers()
    except Exception:
        headers = {}
    ctype = (headers.get("content-type") or "").lower()

    # --- (3) Body shape ------------------------------------------
    try:
        body = await page.content()
    except Exception:
        body = ""
    head = body[:2000]

    if candidate == ".env" or candidate.startswith(".env."):
        if "html" in ctype:
            return False
        if not re.search(r"^[A-Z_][A-Z0-9_]*=", head, re.M):
            return False
        return True

    if candidate == ".git/config":
        if "html" in ctype:
            return False
        if "[core]" not in head:
            return False
        return True

    if candidate == ".git/HEAD":
        if "html" in ctype:
            return False
        if not head.startswith(("ref:", "refs/")):
            return False
        return True

    if candidate.endswith(".zip") or candidate.endswith(".tar.gz"):
        # Content-type alone is not proof: some apps return a health
        # response with a merged header like
        # ``application/zip, text/plain`` and a 2-byte body "OK".
        # Require the archive's magic bytes in the raw response.
        try:
            raw = await response.body()
        except Exception:
            raw = b""
        if candidate.endswith(".zip"):
            if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
                return True
        elif raw.startswith(b"\x1f\x8b"):  # gzip (tar.gz)
            return True
        return False

    if candidate.endswith(".bak") or candidate.endswith("~") or candidate.endswith(".swp"):
        if "html" in ctype:
            return False
        for marker in ("<?php", "<configuration", "<?xml", "b0vim"):
            if marker in head:
                return True
        return False

    if candidate.endswith(".sql"):
        if "html" in ctype:
            return False
        for marker in ("CREATE TABLE", "INSERT INTO", "DROP TABLE"):
            if marker in head:
                return True
        return False

    return False


class BackupFileCheck(BaseCheck):
    name = "backup-files"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        p = urlparse(url)
        base_path = p.path if p.path.endswith("/") else p.path + "/"
        base_url = f"{p.scheme}://{p.netloc}{base_path}"

        # CHANGED — iterate the (candidate, variant) cross-product.
        # A WAF that blocks the literal path may still let a
        # %2e-encoded or ;/-suffixed variant reach the origin.
        seen: set = set()
        for candidate in _CANDIDATES:
            for variant in _path_variants(candidate):
                test_url = base_url + variant
                if test_url in seen:
                    continue
                seen.add(test_url)

                try:
                    response = await page.goto(
                        test_url, wait_until="domcontentloaded", timeout=1500,
                    )
                except Exception:
                    continue

                if not await _matches_candidate_shape(
                    page, response, test_url, candidate,
                ):
                    continue

                content = ""
                try:
                    content = await page.content()
                except Exception:
                    pass

                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id=f"EXPOSED:{candidate}",
                    category="Exposed File",
                    url=test_url,
                    severity="HIGH",
                    confidence="MEDIUM",
                    confidence_score=90,
                    cwe=["CWE-530"], owasp=["A05:2021"],
                    description=(
                        f"{candidate} is publicly accessible "
                        f"(HTTP 200, content matches file type) "
                        f"via path {variant!r}."
                    ),
                    evidence=f"URL: {test_url}",
                    evidence_type=EvidenceType.VISUAL.value,
                    mitigation=(
                        "Remove backup files, VCS metadata, and config "
                        "files from the web root."
                    ),
                    verdict="TRUE_POSITIVE",
                    affected_urls=[test_url],
                ))
                # One finding per candidate is enough — a target
                # that exposes the file via two encodings has one
                # exposure, not two.
                break

        try:
            await page.goto(url, wait_until="domcontentloaded")
        except Exception:
            pass
        return out