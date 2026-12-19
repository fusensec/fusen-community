"""Client-side library check.

Discovers third-party libraries from three independent sources:

  1. DOM query via Playwright
  2. Network-capture buffer installed by BrowserManager
  3. Raw HTML fetched with httpx (works on legacy servers that
     strip <script> tags for automated clients unless a proper
     Referer is sent)

The three lists are merged before version extraction.

Vulnerability cascade
---------------------
Every (library, version) candidate is resolved through a fixed
cascade. Each tier is gated by a config toggle under
``client_libraries``; the order itself is not configurable:

  1. Trivy    - local DB, baked into the worker image
  2. Retire   - local DB, baked into the worker image
  3. OSV      - online, off by default
  4. NVD      - online, subsumed by Trivy, off by default

Any tier that returns a non-empty result wins for that
(library, version) — remaining tiers are not consulted. A tier
that errors or is disabled returns an empty result; the next
tier runs.

Trivy is the same DB the SAST scanner uses, so a CVE found by
DAST for a given (package, version) matches the equivalent
package found by SAST. Retire.js covers legacy browser
libraries that predate npm and are not indexed by Trivy.

All blocking I/O (httpx sync client, subprocess, disk-backed DB
reads) is dispatched through ``asyncio.to_thread`` so the DAST
event loop keeps running while the cascade is in flight.
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urljoin

import httpx
from playwright.async_api import BrowserContext, Page

from core.models import Finding

from .osv_client import OSVClient, build_findings
from .parser import (
    extract_from_content,
    extract_library,
    is_known_library_url,
    is_third_party,
)

logger = logging.getLogger(__name__)


_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}


# Default baked-in path for the Retire.js DB. Present in every
# worker image. Overridable via ``client_libraries.retire_db_path``.
_BAKED_RETIRE_DB = "/app/data/retire_db.json"


class _ScriptExtractor:
    """Collect <script src> and <link rel="stylesheet" href>."""

    from html.parser import HTMLParser as _HP

    class _Inner(_HP):
        def __init__(self) -> None:
            super().__init__()
            self.urls: List[str] = []

        def handle_starttag(self, tag, attrs):
            attrs_dict = dict(attrs)
            if tag == "script":
                src = attrs_dict.get("src")
                if src:
                    self.urls.append(src)
            elif tag == "link":
                rel = (attrs_dict.get("rel") or "").lower()
                if "stylesheet" in rel:
                    href = attrs_dict.get("href")
                    if href:
                        self.urls.append(href)

    def __init__(self) -> None:
        self._parser = self._Inner()

    def feed(self, html: str) -> None:
        self._parser.feed(html)

    @property
    def urls(self) -> List[str]:
        return self._parser.urls


def extract_script_urls_from_html(
    html: str, base_url: str,
) -> List[str]:
    if not html:
        return []
    parser = _ScriptExtractor()
    try:
        parser.feed(html)
    except Exception:
        return []
    out: List[str] = []
    for u in parser.urls:
        try:
            out.append(urljoin(base_url, u))
        except Exception:
            continue
    return out


class ClientLibraryCheck:
    """Discovers third-party libraries loaded by each page."""

    def __init__(self, config) -> None:
        self.config = config
        self.osv = OSVClient(
            cache_dir=getattr(
                config, "client_library_cache_dir",
                "./.dast_sca_cache",
            ),
            ttl_hours=getattr(
                config, "client_library_cache_ttl_hours", 6.0,
            ),
        )
        scope = getattr(config, "client_library_scope", None)
        if not scope:
            third_only = getattr(
                config, "client_library_third_party_only", True,
            )
            scope = "third_party" if third_only else "all"
        self.scope = scope

        self._resolved: Dict[Tuple[str, str], List[Finding]] = {}

        self._http = httpx.Client(
            timeout=15.0,
            follow_redirects=True,
            headers=_BROWSER_HEADERS,
            verify=False,
        )

        self._retire = None
        self._nvd = None

    # ----------------------------------------------------------------
    def _get_retire(self):
        """Lazily construct the Retire.js client.

        Prefers ``client_libraries.retire_db_path`` if set. Otherwise
        auto-detects: baked image path, then cache_dir.
        """
        if self._retire is None:
            from .retire_client import RetireClient

            explicit = str(getattr(
                self.config, "client_library_retire_db_path", "",
            ) or "").strip()

            if explicit:
                cache_path = explicit
            elif Path(_BAKED_RETIRE_DB).exists():
                cache_path = _BAKED_RETIRE_DB
            else:
                cache_dir = getattr(
                    self.config, "client_library_cache_dir",
                    "./.dast_sca_cache",
                )
                cache_path = str(
                    Path(cache_dir) / "retire_db.json"
                )

            ttl_hours = float(getattr(
                self.config,
                "client_library_retire_ttl_hours", 168.0,
            ))

            self._retire = RetireClient(
                cache_path=cache_path,
                ttl_hours=ttl_hours,
                offline=bool(getattr(self.config, "airgap", False)),
            )
        return self._retire

    def _get_nvd(self):
        if self._nvd is None:
            from .nvd_client import NvdClient
            cache_dir = getattr(
                self.config, "client_library_cache_dir",
                "./.dast_sca_cache",
            )
            api_key = getattr(
                self.config, "client_library_nvd_api_key", "",
            ) or None
            ttl = float(getattr(
                self.config,
                "client_library_nvd_cache_ttl_hours",
                168.0,
            ))
            self._nvd = NvdClient(
                api_key=api_key,
                cache_dir=str(Path(cache_dir) / "nvd"),
                cache_ttl_hours=ttl,
            )
            if self._nvd.api_key:
                logger.info("NVD: using API key (50 req/30s)")
            else:
                logger.info(
                    "NVD: no API key (5 req/30s) - set "
                    "client_libraries.nvd_api_key to speed up scans"
                )
        return self._nvd

    # ----------------------------------------------------------------
    async def run(
        self,
        page: Page,
        context: BrowserContext,
        url: str,
        target_host: str,
    ) -> List[Finding]:
        if not getattr(self.config, "client_library_enabled", True):
            return []

        dom_urls = await self._extract_script_urls(page, target_host)
        network_urls, network_bodies = self._read_network_buffer(
            page, target_host,
        )

        # --- Sync HTTP fetch of raw HTML, off the event loop -------
        raw_html = await asyncio.to_thread(self._fetch_raw_html, url)
        raw_urls: List[str] = []
        if raw_html:
            raw_urls = extract_script_urls_from_html(raw_html, url)
            raw_urls = [
                u for u in raw_urls if self._in_scope(u, target_host)
            ]

        logger.debug(
            "Library check %s: DOM=%d network=%d raw=%d scope=%s",
            url, len(dom_urls), len(network_urls),
            len(raw_urls), self.scope,
        )

        all_urls = self._merge_urls(dom_urls, network_urls, raw_urls)
        if not all_urls:
            logger.debug("No script URLs in scope for %s", url)
            return []

        candidates: Dict[Tuple[str, str], str] = {}
        unversioned: List[str] = []

        for u in all_urls:
            parsed = extract_library(u)
            if parsed:
                name, version = parsed
                if len(version) >= 3:
                    candidates.setdefault((name, version), u)
            else:
                unversioned.append(u)

        still_missing: List[str] = []
        for u in unversioned:
            body = network_bodies.get(u)
            if body:
                banner = extract_from_content(body)
                if banner:
                    name, version = banner
                    candidates.setdefault((name, version), u)
                    logger.debug(
                        "Fingerprinted %s -> %s %s (captured body)",
                        u, name, version,
                    )
                else:
                    still_missing.append(u)
            else:
                still_missing.append(u)

        if still_missing:
            # Sync httpx fetches, off the event loop.
            await asyncio.to_thread(
                self._fingerprint_via_httpx,
                still_missing, url, candidates,
            )

        if not candidates:
            logger.debug("No versioned libraries found on %s", url)
            return []

        logger.debug(
            "Resolving %d library/version pairs via cascade",
            len(candidates),
        )
        return await self._resolve_and_build(candidates, url)

    # ----------------------------------------------------------------
    @staticmethod
    def candidates_from_wappalyzer(wappalyzer) -> Dict[Tuple[str, str], str]:
        """(name, version) candidates from Wappalyzer fingerprinting.

        Tech-stack detection already identifies libraries (and often
        their versions) on the landing page, but that data used to be
        display-only: it never reached this SCA cascade. When the
        crawler then yielded zero pages (WAF block / error page /
        off-scope redirect), the per-page library check never ran at
        all and the report showed detected libraries with no
        vulnerable-library findings. Feeding the fingerprinted
        versions through the same cascade closes that gap.
        """
        aliases = {
            "font awesome": "font-awesome",
            "jquery ui": "jquery-ui",
            "jquery migrate": "jquery-migrate",
        }
        candidates: Dict[Tuple[str, str], str] = {}
        for raw_name, info in (wappalyzer or {}).items():
            versions = (info or {}).get("versions") or []
            if not versions:
                continue
            name = str(raw_name).strip().lower()
            name = aliases.get(name, name.replace(" ", "-"))
            version = str(versions[0]).strip().lstrip("v")
            if name and len(version) >= 3:
                candidates.setdefault((name, version), "")
        return candidates

    async def check_candidates(
        self,
        candidates: Dict[Tuple[str, str], str],
        page_url: str,
    ) -> List[Finding]:
        """Resolve pre-discovered (library, version) pairs.

        Used for landing-page / Wappalyzer candidates so library SCA
        does not depend on the crawler yielding a page.
        """
        if not getattr(self.config, "client_library_enabled", True):
            return []
        cleaned = {
            (str(name).strip().lower(), str(version).strip().lstrip("v")): (
                url or page_url
            )
            for (name, version), url in (candidates or {}).items()
            if name and len(str(version).strip()) >= 3
        }
        if not cleaned:
            return []
        return await self._resolve_and_build(cleaned, page_url)

    # ----------------------------------------------------------------
    async def _extract_script_urls(
        self, page: Page, target_host: str,
    ) -> List[str]:
        try:
            urls = await page.evaluate(
                """() => {
                    const out = new Set();
                    document.querySelectorAll('script[src]').forEach(s => {
                        if (s.src) out.add(s.src);
                    });
                    document.querySelectorAll(
                        'link[rel="stylesheet"][href]'
                    ).forEach(l => {
                        if (l.href) out.add(l.href);
                    });
                    return Array.from(out);
                }"""
            )
        except Exception as e:
            logger.debug("DOM extraction failed: %s", e)
            return []
        return [u for u in urls if self._in_scope(u, target_host)]

    # ----------------------------------------------------------------
    def _read_network_buffer(
        self, page: Page, target_host: str,
    ) -> Tuple[List[str], Dict[str, str]]:
        raw_urls = getattr(page, "_dast_scripts", None) or []
        raw_bodies = getattr(page, "_dast_bodies", None) or {}

        urls: List[str] = []
        bodies: Dict[str, str] = {}
        for u in raw_urls:
            if not self._in_scope(u, target_host):
                continue
            urls.append(u)
            body = raw_bodies.get(u)
            if body:
                bodies[u] = body

        try:
            raw_urls.clear()
        except Exception:
            pass
        try:
            raw_bodies.clear()
        except Exception:
            pass

        return urls, bodies

    # ----------------------------------------------------------------
    def _fetch_raw_html(self, url: str) -> str:
        try:
            headers = dict(_BROWSER_HEADERS)
            headers["Referer"] = url
            headers["Sec-Fetch-Dest"] = "document"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Site"] = "none"
            headers["Sec-Fetch-User"] = "?1"

            r = self._http.get(url, headers=headers)
            if r.status_code != 200:
                logger.debug(
                    "raw HTML %s -> HTTP %d", url, r.status_code,
                )
                return ""
            ct = r.headers.get("content-type", "").lower()
            if "html" not in ct and "xhtml" not in ct:
                return ""
            text = r.text
            logger.debug(
                "raw HTML %s -> %d bytes, %d <script> tags",
                url, len(text), text.lower().count("<script"),
            )
            return text
        except Exception as e:
            logger.debug("raw HTML %s -> %s", url, e)
            return ""

    # ----------------------------------------------------------------
    def _in_scope(self, url: str, target_host: str) -> bool:
        if self.scope == "all":
            return True
        if self.scope == "known_libs":
            return is_known_library_url(url) or is_third_party(
                url, target_host,
            )
        return is_third_party(url, target_host)

    @staticmethod
    def _merge_urls(*lists: List[str]) -> List[str]:
        seen: set = set()
        out: List[str] = []
        for lst in lists:
            for u in lst:
                if u in seen:
                    continue
                seen.add(u)
                out.append(u)
        return out

    # ----------------------------------------------------------------
    def _fingerprint_via_httpx(
        self,
        urls: List[str],
        page_url: str,
        candidates: Dict[Tuple[str, str], str],
    ) -> None:
        for u in urls[:30]:
            try:
                headers = dict(_BROWSER_HEADERS)
                headers["Referer"] = page_url
                headers["Sec-Fetch-Dest"] = "script"
                headers["Sec-Fetch-Mode"] = "no-cors"
                headers["Sec-Fetch-Site"] = "same-origin"

                r = self._http.get(u, headers=headers)
                if r.status_code != 200:
                    logger.debug(
                        "httpx %s -> HTTP %d", u, r.status_code,
                    )
                    continue
                content_type = r.headers.get(
                    "content-type", "",
                ).lower()
                if "html" in content_type:
                    logger.debug("httpx %s -> HTML (blocked)", u)
                    continue
                text = r.text[:8192]
            except Exception as e:
                logger.debug("httpx %s -> %s", u, e)
                continue

            banner = extract_from_content(text)
            if banner:
                name, version = banner
                candidates.setdefault((name, version), u)
                logger.info(
                    "SCA candidate: %s %s (from %s)",
                    name, version, u,
                )
            else:
                logger.debug(
                    "No banner in httpx response for %s", u,
                )

    # ----------------------------------------------------------------
    def _resolve_via_trivy(
        self,
        candidates: Dict[Tuple[str, str], str],
    ) -> Dict[Tuple[str, str], List[dict]]:
        """Query Trivy via a synthesized CycloneDX SBOM.

        Uses the same Trivy DB the SAST scanner uses. DB is baked
        into the worker image at ``/var/lib/trivy``. Whether Trivy
        also tries to refresh it at scan time depends on
        ``sca_offline_scan`` — matches SAST behaviour. In air-gap
        the refresh fails silently and the baked DB is used.

        Returns OSV-shaped vuln dicts keyed by ``(pkg_lower, ver)``,
        ready for ``build_findings``.
        """
        if not candidates:
            return {}

        try:
            from shared.runners.trivy_runner import (
                TrivyRunner, find_trivy,
            )
        except ImportError as e:
            logger.debug("Trivy runner unavailable: %s", e)
            return {}

        if find_trivy() is None:
            logger.debug(
                "Trivy binary not installed; skipping Trivy SCA tier",
            )
            return {}

        import json
        import tempfile

        components = []
        for (name, version), _url in candidates.items():
            components.append({
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
            })
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": components,
        }

        with tempfile.TemporaryDirectory(prefix="fusen-sbom-") as tmp:
            sbom_path = Path(tmp) / "sbom.json"
            sbom_path.write_text(
                json.dumps(sbom), encoding="utf-8",
            )

            try:
                runner = TrivyRunner(
                    # sbom mode supports vuln only — no secret
                    # scanner on a synthesized SBOM.
                    scanners=["vuln"],
                    severity=list(getattr(
                        self.config, "sca_severity",
                        ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    )),
                    ignore_unfixed=bool(getattr(
                        self.config, "sca_ignore_unfixed", False,
                    )),
                    scan_mode="sbom",
                    scan_timeout=int(getattr(
                        self.config, "sca_scan_timeout", 1800,
                    )),
                    db_repository=str(getattr(
                        self.config, "sca_db_repository", "",
                    ) or ""),
                    java_db_repository=str(getattr(
                        self.config,
                        "sca_java_db_repository", "",
                    ) or ""),
                    offline_scan=bool(getattr(
                        self.config, "sca_offline_scan", False,
                    )),
                    detection_priority=str(getattr(
                        self.config, "sca_detection_priority", "precise",
                    ) or "precise"),
                )
                results = runner.run_as_dicts(str(sbom_path))
            except Exception as e:
                logger.debug("Trivy sbom run failed: %s", e)
                return {}

        if results:
            logger.debug(
                "Trivy sbom: %d component(s) -> %d package(s) with vulns",
                len(components), len(results),
            )
        return results

    # ----------------------------------------------------------------
    async def _resolve_and_build(
        self,
        candidates: Dict[Tuple[str, str], str],
        page_url: str,
    ) -> List[Finding]:
        to_query: List[Tuple[str, str]] = []
        results: Dict[Tuple[str, str], List[Finding]] = {}

        for key in candidates:
            if key in self._resolved:
                results[key] = self._resolved[key]
            else:
                to_query.append(key)

        if to_query:
            still_missing: List[Tuple[str, str]] = list(to_query)

            # --- Tier 1: Trivy (local DB, baked into image) ----
            if getattr(
                self.config, "client_library_trivy_enabled", True,
            ):
                trivy_candidates = {
                    k: candidates[k] for k in still_missing
                }
                try:
                    trivy_results = await asyncio.to_thread(
                        self._resolve_via_trivy, trivy_candidates,
                    )
                except Exception as e:
                    logger.debug("Trivy SCA tier failed: %s", e)
                    trivy_results = {}

                remaining: List[Tuple[str, str]] = []
                for key in still_missing:
                    url = candidates[key]
                    vulns = trivy_results.get(key, []) or []
                    if vulns:
                        logger.info(
                            "SCA [Trivy]: %s %s has %d vuln(s)",
                            key[0], key[1], len(vulns),
                        )
                    else:
                        remaining.append(key)

                    findings = build_findings(
                        library_name=key[0],
                        library_version=key[1],
                        library_url=url,
                        page_url=page_url,
                        vulns=vulns,
                    )
                    self._resolved[key] = findings
                    results[key] = findings
                still_missing = remaining

            # --- Tier 2: Retire.js (legacy libraries) ----------
            if still_missing and getattr(
                self.config, "client_library_retire_enabled", True,
            ):
                remaining = []
                for key in still_missing:
                    url = candidates[key]
                    try:
                        retire_vulns = await asyncio.to_thread(
                            self._get_retire().query, key[0], key[1],
                        )
                    except Exception as e:
                        logger.debug(
                            "Retire.js lookup failed for %s %s: %s",
                            key[0], key[1], e,
                        )
                        retire_vulns = []

                    if retire_vulns:
                        logger.info(
                            "SCA [Retire.js]: %s %s has %d vuln(s)",
                            key[0], key[1], len(retire_vulns),
                        )
                    else:
                        remaining.append(key)

                    findings = build_findings(
                        library_name=key[0],
                        library_version=key[1],
                        library_url=url,
                        page_url=page_url,
                        vulns=retire_vulns,
                    )
                    self._resolved[key] = findings
                    results[key] = findings
                still_missing = remaining

            # --- Tier 3: OSV (online, off by default) ----------
            if still_missing and getattr(
                self.config, "client_library_osv_enabled", False,
            ):
                remaining = []
                for key in still_missing:
                    url = candidates[key]
                    try:
                        osv_lists = await asyncio.to_thread(
                            self.osv.query_batch, [key], "npm",
                        )
                        osv_vulns = (
                            osv_lists[0] if osv_lists else []
                        ) or []
                    except Exception as e:
                        logger.debug(
                            "OSV lookup failed for %s %s: %s",
                            key[0], key[1], e,
                        )
                        osv_vulns = []

                    if osv_vulns:
                        logger.info(
                            "SCA [OSV]: %s %s has %d vuln(s)",
                            key[0], key[1], len(osv_vulns),
                        )
                    else:
                        remaining.append(key)

                    findings = build_findings(
                        library_name=key[0],
                        library_version=key[1],
                        library_url=url,
                        page_url=page_url,
                        vulns=osv_vulns,
                    )
                    self._resolved[key] = findings
                    results[key] = findings
                still_missing = remaining

            # --- Tier 4: NVD (online, subsumed by Trivy) -------
            if still_missing and getattr(
                self.config, "client_library_nvd_enabled", False,
            ):
                remaining = []
                for key in still_missing:
                    url = candidates[key]
                    try:
                        nvd_vulns = await asyncio.to_thread(
                            self._get_nvd().query_cpe,
                            key[0], key[1],
                        )
                    except Exception as e:
                        logger.debug(
                            "NVD lookup failed for %s %s: %s",
                            key[0], key[1], e,
                        )
                        nvd_vulns = []

                    if nvd_vulns:
                        logger.info(
                            "SCA [NVD]: %s %s has %d vuln(s)",
                            key[0], key[1], len(nvd_vulns),
                        )
                    else:
                        remaining.append(key)

                    findings = build_findings(
                        library_name=key[0],
                        library_version=key[1],
                        library_url=url,
                        page_url=page_url,
                        vulns=nvd_vulns,
                    )
                    self._resolved[key] = findings
                    results[key] = findings
                still_missing = remaining

            # --- Any keys that survived every tier -------------
            for key in still_missing:
                if key not in self._resolved:
                    self._resolved[key] = []
                    results[key] = []

        flat: List[Finding] = []
        for key, findings in results.items():
            for f in findings:
                clone = Finding(
                    source=f.source,
                    rule_id=f.rule_id,
                    category=f.category,
                    url=f.url,
                    severity=f.severity,
                    confidence=f.confidence,
                    confidence_score=f.confidence_score,
                    cvss_score=getattr(f, "cvss_score", None),
                    cwe=list(f.cwe),
                    owasp=list(f.owasp),
                    description=f.description,
                    evidence=f.evidence,
                    evidence_type=f.evidence_type,
                    mitigation=f.mitigation,
                    references=list(f.references),
                    verdict=f.verdict,
                    affected_urls=[page_url],
                )
                flat.append(clone)
        return flat