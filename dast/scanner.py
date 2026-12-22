"""Top-level DAST scanner."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.enums import EvidenceType, FindingSource
from core.exceptions import TargetUnreachable
from core.models import Finding, ScanSummary
from core.progress import ProgressReporter
from shared.llm_client import OllamaClient
from shared.report_utils import public_engine_label
from shared.severity import (
    meets_or_exceeds,
    reconcile_severity,
    severity_sort_key,
)
from shared.text_utils import clean_text
from shared.verdict_policy import (
    filtered_count_threshold_aware,
    is_honest,
    llm_verdict,
    severity_for,
    should_drop_on_llm,
)

from .attack_taxonomy import build_taxonomy
from .browser.browser_manager import BrowserManager
from .browser.crawler import (
    Crawler, dedup_key_for_url, build_auth_seeds,
)
from .checks import (
    HeaderCheck,
    CookieCheck,
    CsrfCheck,
    CleartextCheck,
    DirListingCheck,
    BackupFileCheck,
    InfoDisclosureCheck,
    OpenRedirectCheck,
    LoginSqliCheck,
    HostHeaderCheck,
    CrlfCheck,
    GraphqlCheck,
    JwtCheck,
    DeserializationCheck,
    MassAssignmentCheck,
    CsvInjectionCheck,
    PrototypePollutionCheck,
    Log4shellCheck,
    CorsCheck,                 # NEW
    ResponseDataCheck,         # NEW
    # Previously unwired checks
    ClickjackingCheck,
    PathBypassCheck,
    PasswordResetPoisoningCheck,
    # Missing-attacks priority classes
    RequestSmugglingCheck,
    CachePoisoningCheck,
    FileUploadCheck,
    JwtAlgConfusionCheck,
    OAuthMisconfigCheck,
    WebSocketCheck,
    IdorCheck,
    ApiVersionDowngradeCheck,
    # Full DVWA menu + high-value gaps
    RateLimitCheck, CaptchaCheck, WeakSessionCheck, SessionFixationCheck,
    DomXssCheck, StoredXssCheck, CspBypassCheck, ClientValidationCheck,
    BlindSqliInbandCheck, DefaultCredentialsCheck,
    TlsConfigCheck, MethodCheck, RaceConditionCheck,
)
from .checks.default_pages_checks import DefaultPagesCheck
from .injectors.confirmer import FindingConfirmer
from .injectors.vuln_types import get as get_vuln_type
from .parallel import gather_limited
from .injectors.dynamic_tester import DynamicTester
from .injectors.payloads import build_payload_set
from .reporting.html_report import HtmlReportGenerator
from .reporting.pdf_report import DastReportGenerator
from .sca import ClientLibraryCheck

from .api import (
    discover_spec,
    OpenAPIWalker,
    GraphQLWalker,
    XHRWalker,
)

from .tech_stack import TechStack, detect_tech_stack

logger = logging.getLogger(__name__)


_REACHABILITY_ATTEMPTS = 3
_REACHABILITY_DELAY_S = 5.0
_REACHABILITY_TIMEOUT_S = 10.0

_SITE_WIDE_TYPES = {
    "Missing Header", "Info Disclosure",
    "Missing CSP Header", "Missing HSTS Header",
    "Missing X-Frame-Options Header",
    "Missing X-Content-Type-Options Header",
    "Missing Referrer-Policy Header",
    "Missing Permissions-Policy Header",
    "Server Version Disclosure", "X-Powered-By Disclosure",
}
_SITE_WIDE_PREFIXES = ("HEADER:", "INFO-DISCLOSURE", "CORS:")

_STATIC_FINDING_CATEGORIES = {
    "Missing Header",
    "Insecure Cookie",
    "CSRF",
    "Cleartext",
    "Dir Listing",
    "Exposed File",
    "Info Disclosure",
    "CORS Misconfiguration",       # NEW
    "Sensitive Data in Response",  # NEW
}

# --- Brute-force parameter dictionary ---
_BRUTEFORCE_PARAMS = {
    "url", "uri", "link", "src", "dest", "redirect", "proxy", "fetch",
    "stockApi", "webhook", "callback", "host", "target", "domain", "feed",
    "file", "path", "page", "doc", "document", "template", "folder", "include",
    "id", "user_id", "account", "id_user", "select", "query", "search", "q",
    "cmd", "exec", "command", "ping", "daemon", "system",
    "action", "method", "param", "data"
}

# Checks that never navigate or mutate the shared browser page. They use
# context.request (or only read the DOM via page.evaluate), so they can be
# gathered concurrently with a bounded semaphore + shared rate limiter.
_PARALLEL_SAFE_CHECKS = {
    "cookie", "csrf", "cleartext", "dir-listing", "info-disclosure",
    "response-data", "cors", "host-header", "crlf", "path-bypass",
    "idor", "api-version-downgrade", "cache-poisoning", "csp-bypass",
    "http-methods", "tls-config", "weak-session", "captcha-bypass",
    "session-fixation", "blind-sqli-inband", "graphql",
    "oauth-misconfig", "jwt", "jwt-alg-confusion", "mass-assignment",
    "prototype-pollution", "deserialization", "log4shell",
    "password-reset-poisoning", "client-validation", "file-upload",
    "race-condition", "websocket-cswsh", "clickjacking",
    "request-smuggling", "stored-xss",
}

async def _check_url_reachable(url: str) -> tuple:
    import asyncio
    import httpx

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    }

    last_error = ""
    for attempt in range(1, _REACHABILITY_ATTEMPTS + 1):
        try:
            async with httpx.AsyncClient(
                timeout=_REACHABILITY_TIMEOUT_S,
                follow_redirects=True,
                verify=False,
            ) as client:
                await client.get(url, headers=headers)
            logger.debug(
                "Reachability: %s responded on attempt %d", url, attempt,
            )
            return True, ""
        except Exception as e:
            last_error = f"{type(e).__name__}: {e}"
            logger.debug(
                "Reachability attempt %d/%d for %s failed: %s",
                attempt, _REACHABILITY_ATTEMPTS, url, last_error,
            )
            if attempt < _REACHABILITY_ATTEMPTS:
                await asyncio.sleep(_REACHABILITY_DELAY_S)

    return False, last_error


_FORM_ACTION_RE = re.compile(r"POST form at '([^']+)'")
_JSESSION_RE = re.compile(r";jsessionid=[^/?]+", re.IGNORECASE)
_CVE_RE = re.compile(
    r"(CVE-\d{4}-\d+|GHSA-[\w-]+|MAL-[\w-]+)", re.IGNORECASE,
)
_LIB_RULE_RE = re.compile(r"^CLIENT-LIB:([\w.-]+?)[-._]\d")


def _extract_form_action(evidence: str) -> str:
    m = _FORM_ACTION_RE.search(evidence or "")
    return m.group(1) if m else ""


def _normalize_form_action(action: str) -> str:
    if not action:
        return ""
    try:
        action = action.split("#", 1)[0].split("?", 1)[0]
        p = urlparse(action)
        path = _JSESSION_RE.sub("", p.path or "")
        path = path.rstrip("/") or "/"
        return path
    except Exception:
        return (action.split("#", 1)[0].split("?", 1)[0].rstrip("/") or "/")


def _extract_library_name(rule_id: str) -> str:
    if not rule_id:
        return ""
    if not rule_id.startswith("CLIENT-LIB:"):
        return rule_id
    tail = rule_id[len("CLIENT-LIB:"):]
    m = _LIB_RULE_RE.match(rule_id)
    if m:
        return m.group(1)
    return re.split(r"[-._]\d", tail)[0] or tail


def _extract_cve(text: str) -> str:
    m = _CVE_RE.search(text or "")
    return m.group(1).upper() if m else ""


# ====================================================================
# Round-2 Issue 3: hostname repair for LLM-generated prose
# ====================================================================
_HOST_RE = re.compile(
    r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE,
)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            curr[j] = min(
                prev[j] + 1,
                curr[j - 1] + 1,
                prev[j - 1] + (1 if ca != cb else 0),
            )
        prev = curr
    return prev[-1]


def _make_host_repair(target_host: str):
    if not target_host:
        return lambda text: text

    real = target_host.lower()

    def _repair(text: str) -> str:
        if not text:
            return text

        def _fix(m: re.Match) -> str:
            candidate = m.group(1).lower()
            if candidate == real:
                return m.group(1)
            if len(candidate) < 6 or "." not in candidate:
                return m.group(1)
            if abs(len(candidate) - len(real)) > 4:
                return m.group(1)
            if _levenshtein(candidate, real) <= 4:
                return target_host
            return m.group(1)

        return _HOST_RE.sub(_fix, text)

    return _repair


def _cap_missing_control_severity(findings: List[Finding]) -> None:
    """Keep missing-header / missing-CSRF-token findings at MEDIUM max.

    These are absence-of-control observations, not demonstrated
    exploitation. The checks themselves emit MEDIUM or lower, but this
    central guard also covers any future check, dedup merge, LLM
    enrichment or CVSS reconciliation that would raise them.
    """
    ceiling = severity_sort_key("MEDIUM")
    for finding in findings:
        rule = (finding.rule_id or "").upper()
        if not (rule.startswith("HEADER:") or rule.startswith("CSRF:")):
            continue
        # severity_sort_key is inverse-ranked: CRITICAL=0 ... INFO=4.
        if severity_sort_key(finding.severity) < ceiling:
            logger.debug(
                "Capping %s severity %s -> MEDIUM",
                finding.rule_id, finding.severity,
            )
            finding.severity = "MEDIUM"
        finding.severity_locked = True


class DastScanner:
    def __init__(
        self,
        config,
        llm_client: Optional[OllamaClient] = None,
        fail_dast_on: Optional[str] = None,
        auth=None,
        progress: Optional[ProgressReporter] = None,
    ) -> None:
        self.config = config
        self.llm = llm_client
        self.fail_dast_on = (
            fail_dast_on.strip().upper() if fail_dast_on else None
        )
        self.auth = auth
        self.progress = progress or ProgressReporter()
        self.throttle_detected = False
        self.truncated = False
        self._pages_scanned = 0
        self._response_times: List[int] = []
        self.warnings: List[str] = []
        self._waf_probed: bool = False
        self._waf_detected: bool = False
        self._waf_name: str = ""
        self.tech_stack: TechStack = TechStack()

    async def scan(
        self,
        target_url: str,
        scan_type: str = "all",
        output_pdf: Optional[str] = None,
        write_html: bool = True,
        write_json: bool = True,
        write_pdf: bool = True,
        write_sarif=None,  # SAST_OUTPUT_EXIT_NOPROXY None=config default (worker)
     ) -> ScanSummary:
        target_host = urlparse(target_url).hostname or ""
        started = time.time()

        if getattr(self.config, "_scan_id", "unknown") in (
            "", "unknown",
        ):
            import uuid as _uuid
            self.config._scan_id = f"cli-{_uuid.uuid4().hex[:12]}"
            logger.debug(
                "CLI scan: unique scan_id=%s",
                self.config._scan_id,
            )
        # Community uses only built-in payloads (no third-party corpus).
        self._waf_probed = False
        self._waf_detected = False
        self._waf_name = ""
        self.tech_stack = TechStack()

        self.progress.start("Checking target reachability")
        reachable, err = await _check_url_reachable(target_url)
        if not reachable:
            self.progress.finish("FAILED")
            raise TargetUnreachable(
                f"Target URL {target_url} is unreachable after "
                f"{_REACHABILITY_ATTEMPTS} attempts "
                f"({err or 'no response'})"
            )
        self.progress.finish("reachable")

        bm = BrowserManager(self.config)
        self.progress.start("Launching browser")
        await bm.launch()
        self.progress.finish()

        if getattr(self.config, "enable_tech_detection", True):
            self.progress.start("Fingerprinting stack")
            try:
                self.tech_stack = await detect_tech_stack(
                    bm, target_url,
                    timeout_ms=int(getattr(
                        self.config, "tech_detection_timeout_ms", 10000,
                    )),
                )
                self.progress.finish(self.tech_stack.summary())
                logger.info(
                    "Detected stack: %s", self.tech_stack.summary(),
                )
            except Exception as e:
                logger.debug("Tech stack detection failed: %s", e)
                self.tech_stack = TechStack()
                self.progress.finish("unknown")

        if self.config.waf_evasion.enabled:
            self.progress.start("Detecting WAF")
            from .browser.waf_probe import detect_waf
            try:
                waf_detected, waf_name = await detect_waf(bm, target_url)
            except Exception as e:
                logger.debug("WAF probe failed: %s", e)
                waf_detected, waf_name = False, ""

            if not waf_detected and self.tech_stack.waf:
                waf_detected = True
                waf_name = str(self.tech_stack.waf)

            self._waf_probed = True
            self._waf_detected = bool(waf_detected)
            self._waf_name = str(waf_name or "")

            if self._waf_detected:
                self.progress.finish(f"detected: {self._waf_name}")
            elif getattr(self.config.waf_evasion, "force", False):
                self.progress.finish("none (forced)")
            else:
                self.progress.finish("none — soft evasion")
                # No silent payload reduction: only apply a cap when it was
                # explicitly configured.
                soft_cap = getattr(
                    self.config.waf_evasion, "soft_evasion_payload_cap", None,
                )
                if soft_cap is not None:
                    soft_cap = int(soft_cap)
                    self.config.waf_evasion.max_evasion_payloads_per_input = soft_cap
                    logger.info(
                        "Soft evasion payload cap explicitly set to %d",
                        soft_cap,
                    )
                else:
                    logger.info(
                        "Soft evasion: using default evasion payload limit "
                        "(no silent reduction applied)",
                    )

            self.config.waf_evasion.detected_waf = self._waf_name

        # Build the profile/stack-aware plan once per scan. Both this
        # method and _run_pipeline() consume the same taxonomy instance.
        self._taxonomy = build_taxonomy(
            getattr(self.config, "profile", "normal") or "normal",
        )
        self._taxonomy.log_plan(self.tech_stack, self.config)

        findings = []
        default_pages_ok, _ = self._taxonomy.should_run(
            "default-pages", self.tech_stack, self.config,
        )
        if default_pages_ok and getattr(
            self.config, "enable_default_pages_check", True,
        ):
            self.progress.start("Default pages discovery")
            try:
                from .browser.rate_limiter import RateLimiter
                rate = RateLimiter(
                    rate_per_second=float(getattr(
                        self.config, "requests_per_second", 5.0,
                    )),
                    burst=int(getattr(
                        self.config, "request_burst", 10,
                    )),
                )
                default_pages_check = DefaultPagesCheck(
                    self.config, rate=rate, tech_stack=self.tech_stack,
                )
                default_findings = await default_pages_check.run(
                    bm.page, bm.context, target_url, target_host,
                )
                findings.extend(default_findings)
                self.progress.finish(f"{len(default_findings)} findings")
            except Exception as e:
                logger.exception("Default pages check failed: %s", e)
                self.progress.finish("failed")

        # Target-scoped checks: one probe set per host, before auth (they
        # test the edge/anonymous surface — proxies, caches, API versions).
        # Each instance keeps its own `_tested_hosts` guard.
        target_scoped_checks = self._taxonomy.filter_checks(
            (
                RequestSmugglingCheck(self.config),
                CachePoisoningCheck(self.config),
                ApiVersionDowngradeCheck(self.config),
                TlsConfigCheck(self.config),
                MethodCheck(self.config),
            ),
            self.tech_stack,
            self.config,
        )
        for check in target_scoped_checks:
            try:
                findings.extend(
                    await check.run(
                        bm.page, bm.context, target_url, target_host,
                    )
                )
            except Exception as e:
                logger.debug(
                    "Target-scoped check %s failed on %s: %s",
                    check.name, target_url, e,
                )

        authenticated = False
        auth_error = None
        if self.auth is not None:
            self.progress.start("Authenticating")
            try:
                # AUTH_OVERALL_TIMEOUT: auth failure -> anonymous warning below
                await asyncio.wait_for(
                    # AUTH_VERIFY_RETRY: 300s fits two
                    # attempts with 60s verification;
                    # still bounded, never hangs forever.
                    bm.apply_auth(self.auth), timeout=300,
                )
                self._auth_landing_url = (
                    getattr(bm.page, "url", "") or "")
                self._authenticated = True
                authenticated = True
                self.progress.finish("session established")
                logger.info(
                    "Authenticated session established via auth config %s",
                    self.auth.source_path,
                )
            except Exception as e:
                self.progress.finish("FAILED")
                auth_error = str(e)
                logger.warning(
                    "Authentication failed for %s: %s. Continuing scan "
                    "anonymously; login-protected pages will be reported "
                    "as untested.", target_url, e,
                )

        if not authenticated:
            # The report must never present an anonymous crawl as a
            # complete assessment: everything behind the login page is
            # untested, and that is usually where the injectable code is.
            detail = ""
            if auth_error:
                detail = (
                    " Authentication was attempted but failed: "
                    f"{auth_error}"
                )
            else:
                detail = " No credentials were configured."
            self.warnings.append(
                "Scan was anonymous: login-protected pages were not "
                f"crawled or tested.{detail}"
            )

        try:
            crawl_findings = await self._run_pipeline(
                bm, target_url, target_host, scan_type,
            )
            findings.extend(crawl_findings)
        finally:
            await bm.close()

        self.progress.start("Deduplicating")
        findings = self._deduplicate(findings)
        self.progress.finish(f"{len(findings)} unique")

        filtered_findings: List[Finding] = []

        if self.llm and self.llm.available and findings:
            findings, llm_dropped = self._enrich_findings(
                findings, target_host=target_host,
            )
            filtered_findings.extend(llm_dropped)

        for f in findings:
            try:
                f.severity = reconcile_severity(f)
            except Exception:
                pass

        # Final guarantee: absence-of-control findings never exceed MEDIUM.
        _cap_missing_control_severity(findings)

        threshold_hit = self._threshold_hit(findings, filtered_findings)

        self.progress.start("Building summary")

        tech_stack_summary = ""
        tech_stack_languages: List[str] = []
        tech_stack_frameworks: List[str] = []
        tech_stack_cms = ""
        if self.tech_stack.has_any_signal():
            tech_stack_summary = self.tech_stack.summary()
            tech_stack_languages = sorted(
                self.tech_stack.languages,
                key=self.tech_stack.languages.get,
                reverse=True,
            )
            tech_stack_frameworks = sorted(
                self.tech_stack.frameworks,
                key=self.tech_stack.frameworks.get,
                reverse=True,
            )
            tech_stack_cms = self.tech_stack.cms or ""

        if self._pages_scanned == 0:
            # A zero-page crawl (WAF block, error page, off-scope
            # redirect) must never read as a clean scan. Landing-page
            # library SCA still runs (see _run_pipeline), but every
            # per-page check was skipped.
            self.warnings.append(
                "Crawler yielded 0 pages: per-page DAST checks did "
                "not run (possible WAF block, error page, or "
                "off-scope redirect). Only landing-page checks "
                "such as client-library SCA were performed."
            )

        summary = ScanSummary(
            target=target_url,
            warnings=list(self.warnings),
            scan_type="DAST",
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration_seconds=time.time() - started,
            pages_scanned=self._pages_scanned,
            findings=findings,
            raw_findings_count=len(findings) + len(filtered_findings),
            filtered_findings=filtered_findings,
            filtered_findings_count=len(filtered_findings),
            throttle_detected=self.throttle_detected,
            scan_truncated=self.truncated,
            threshold_hit=threshold_hit,
            authenticated=authenticated,
            auth_config_path=(
                self.auth.source_path if self.auth else ""
            ),
            llm_provider=public_engine_label(
                (
                    (getattr(self.config, "report_llm_display", "", ) or "")
                    or f"ollama ({self.llm.model})"
                )
                if self.llm and self.llm.available
                else "none (evidence-only)"
            ),
            waf_probed=self._waf_probed,
            waf_detected=self._waf_detected,
            waf_name=self._waf_name,
            tech_stack_summary=tech_stack_summary,
            tech_stack_languages=tech_stack_languages,
            tech_stack_frameworks=tech_stack_frameworks,
            tech_stack_cms=tech_stack_cms,
        )
        summary.recompute_counts()
        self.progress.finish()

        from shared.cwe_references import references_for_cwes
        for f in summary.findings:
            cwe_refs = references_for_cwes(f.cwe)
            if not f.references:
                f.references = cwe_refs
            else:
                for url in cwe_refs:
                    if url not in f.references:
                        f.references.append(url)

        _want_sarif = bool(getattr(self.config, "write_sarif", True)) if write_sarif is None else bool(write_sarif)  # SAST_OUTPUT_EXIT_NOPROXY
        if write_pdf or write_html or write_json or _want_sarif:
            self.progress.start("Writing reports")
            try:
                logger.info(
                    "DAST write_reports: pdf=%s json=%s html=%s "
                    "output_pdf=%r report_output_dir=%r",
                    write_pdf, write_json, write_html,
                    output_pdf, self.config.report_output_dir,
                )
                self._write_reports(
                    summary, target_host, output_pdf,
                    write_html=write_html,
                    write_json=write_json,
                    write_pdf=write_pdf,
                )

                if _want_sarif:
                    try:
                        from .reporting.sarif_report import write_sarif
                        out_dir = Path(self.config.report_output_dir)
                        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                        safe_host = (
                            target_host.replace(".", "_").replace(":", "_")
                            or "target"
                        )
                        sarif_path = (Path(output_pdf).with_suffix(".sarif") if output_pdf else out_dir / f"dast_report_{safe_host}_{ts}.sarif")  # SAST_OUTPUT_EXIT_NOPROXY
                        write_sarif(summary, sarif_path)
                        logger.debug("SARIF report: %s", sarif_path)
                    except Exception as e:
                        logger.warning("SARIF export failed: %s", e)
            except Exception:
                logger.exception("DAST write_reports FAILED")
                raise
            self.progress.finish()

        return summary

    async def _run_page_checks(
        self, checks, page, context, url, target_host, rate,
    ) -> List[Finding]:
        """Run a page's checks: safe ones concurrently, the rest in order.

        Checks that navigate or mutate the shared browser page must stay
        sequential. Everything else is gathered with a bounded semaphore
        and the scan's shared rate limiter.
        """
        safe = [c for c in checks if getattr(c, "name", "") in _PARALLEL_SAFE_CHECKS]
        unsafe = [c for c in checks if c not in safe]

        limit = max(1, int(getattr(self.config, "parallel_checks", 4)))
        batches = await gather_limited(
            [
                (lambda c=c: c.run(page, context, url, target_host))
                for c in safe
            ],
            limit=limit,
            rate=rate,
        )

        results: List[Finding] = []
        for batch in batches:
            if batch:
                results.extend(batch)

        for check in unsafe:
            try:
                results.extend(
                    await check.run(page, context, url, target_host)
                )
            except Exception as e:
                logger.debug(
                    "Check %s failed on %s: %s",
                    getattr(check, "name", "?"), url, e,
                )
        return results

    async def _run_bruteforce_params(
        self, bm, url: str, tester, confirmer, target_host: str,
        endpoints: Optional[List[str]] = None,
    ) -> List[Finding]:
        """Discover hidden/undocumented parameters on crawled endpoints.

        Response-difference discovery only: for each endpoint we establish
        a baseline response, then submit each candidate parameter name with
        a benign value and compare status, body hash and body length. Only
        a real difference produces a finding.
        """
        from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
        import hashlib
        import json

        vt = get_vuln_type("hidden_param")
        candidates = list(endpoints or []) or [url]
        # Prefer endpoints that already carry parameters or forms.
        def richness(u: str) -> int:
            parsed = urlparse(u)
            return len(parse_qsl(parsed.query, keep_blank_values=True))
        candidates = sorted(dict.fromkeys(candidates), key=richness, reverse=True)
        cap = max(1, int(getattr(self.config, "hidden_param_max_endpoints", 5)))
        candidates = candidates[:cap]

        findings: List[Finding] = []
        for endpoint in candidates:
            parsed = urlparse(endpoint)
            base = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path, "", "", "",
            ))
            original = parse_qsl(parsed.query, keep_blank_values=True)

            try:
                base_resp = await bm.context.request.get(
                    base, timeout=5000, max_redirects=0,
                )
                base_status = base_resp.status
                base_body = await base_resp.text()
            except Exception:
                continue
            base_hash = hashlib.sha256(base_body.encode("utf-8", "replace")).hexdigest()
            base_len = len(base_body)

            names = set(_BRUTEFORCE_PARAMS)
            names.update(k for k, _ in original)
            for param in sorted(names):
                pairs = [(k, v) for k, v in original if k != param]
                pairs.append((param, "fusenprobe"))
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, urlencode(pairs), parsed.fragment,
                ))
                try:
                    resp = await bm.context.request.get(
                        test_url, timeout=5000, max_redirects=0,
                    )
                    body = await resp.text()
                except Exception:
                    continue

                status_diff = resp.status != base_status
                body_hash = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
                body_diff = (
                    body_hash != base_hash
                    and abs(len(body) - base_len) > 100
                )
                if not (status_diff or body_diff):
                    continue

                finding = Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:HIDDEN-PARAM",
                    category=vt.label,
                    url=base,
                    field_name=param,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"Adding the undocumented parameter '{param}' "
                        f"changed the response (status {base_status} -> "
                        f"{resp.status}, body {base_len} -> {len(body)} "
                        f"bytes), indicating a hidden input the crawler "
                        f"could not discover."
                    ),
                    evidence=(
                        f"baseline={base_status}/{base_len}B/"
                        f"{base_hash[:12]}\n"
                        f"mutated={resp.status}/{len(body)}B/"
                        f"{body_hash[:12]}\nparam={param}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[test_url],
                    payload=f"{param}=fusenprobe",
                )
                findings.append(finding)
                logger.info(
                    "Hidden parameter %s discovered on %s", param, base,
                )
                break  # one confirmed hidden param per endpoint is enough

        return findings

    def _enrich_findings(
        self,
        findings: List[Finding],
        target_host: str = "",
    ) -> Tuple[List[Finding], List[Finding]]:
        threshold = (
            getattr(
                self.config,
                "llm_min_severity_for_enrichment", "MEDIUM",
            ) or "MEDIUM"
        ).upper().strip()
        thr_rank = severity_sort_key(threshold)

        for f in findings:
            f.evidence = clean_text(f.evidence or "") or f.evidence
            f.description = (
                clean_text(f.description or "") or f.description
            )
            f.impact = clean_text(f.impact or "")
            f.mitigation = (
                clean_text(f.mitigation or "") or f.mitigation
            )

        to_enrich: List[Finding] = []
        skipped_category = 0
        skipped_severity = 0

        for f in findings:
            if (f.category or "") in _STATIC_FINDING_CATEGORIES:
                skipped_category += 1
                continue
            if severity_sort_key(f.severity) > thr_rank:
                skipped_severity += 1
                continue
            to_enrich.append(f)

        total_findings = max(1, len(findings))

        def _pct(n: int) -> int:
            return min(100, int(n * 100 / total_findings))

        total_skipped = skipped_category + skipped_severity
        if total_skipped:
            logger.info(
                "LLM enrichment: %d/%d (%d%%) to analyze, "
                "%d/%d (%d%%) skipped (%d by category, %d below %s)",
                len(to_enrich), total_findings, _pct(len(to_enrich)),
                total_skipped, total_findings, _pct(total_skipped),
                skipped_category, skipped_severity, threshold,
            )
            self.progress.banner(
                f"Skipping LLM for {total_skipped}/{total_findings} "
                f"finding(s) ({_pct(total_skipped)}%; "
                f"{skipped_category} static, "
                f"{skipped_severity} below {threshold})"
            )

        # Fan out the independent LLM enrichment calls. The client is
        # thread-safe (RLock-protected in OllamaClient); applying results
        # back to findings stays in the single-threaded loop below.
        enrichment_results = {}
        enrich_targets = list(to_enrich)
        if enrich_targets and getattr(self, "llm", None):
            workers = max(1, min(
                8, int(getattr(self.config, "ollama_max_workers", 1) or 1),
            ))
            # A slow local model must not stall the whole scan. Bound the
            # total triage time and each individual call; findings that are
            # not enriched are still kept with their original verdict.
            budget_s = max(1, int(
                os.getenv("SCANNER_DAST_LLM_BUDGET_SECONDS")
                or getattr(self.config, "dast_llm_triage_budget_seconds", 180)
                or 180
            ))
            call_timeout_s = max(5, min(
                int(getattr(self.config, "ollama_timeout_ms", 120_000)) // 1000,
                budget_s,
            ))
            deadline = time.monotonic() + budget_s
            executor = ThreadPoolExecutor(max_workers=workers)
            futures = {}
            try:
                futures = {
                    executor.submit(
                        self.llm.enrich_dast,
                        vuln_type=(f.category or "finding").lower(),
                        evidence=f.evidence or f.description,
                        payload=f.payload or "",
                        snippet=f.evidence or "",
                    ): id(f)
                    for f in enrich_targets
                }
                try:
                    for future in as_completed(futures, timeout=budget_s):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        try:
                            enrichment_results[futures[future]] = (
                                future.result(timeout=min(call_timeout_s, remaining))
                            )
                        except Exception as ex:
                            logger.debug("Parallel enrich failed: %s", ex)
                            enrichment_results[futures[future]] = None
                except Exception as ex:
                    logger.warning(
                        "LLM triage budget exhausted after %ds (%s); "
                        "keeping remaining findings unenriched",
                        budget_s, type(ex).__name__,
                    )
                    self.warnings.append(
                        f"LLM triage time budget exhausted after "
                        f"{budget_s}s: remaining findings are shown "
                        "without LLM enrichment/triage. Increase "
                        "dast_llm_triage_budget_seconds for full triage."
                    )
            except Exception as ex:
                logger.debug("Parallel enrichment setup failed: %s", ex)
            finally:
                for future in futures:
                    if not future.done():
                        future.cancel()
                executor.shutdown(wait=False, cancel_futures=True)

        kept: List[Finding] = []
        dropped: List[Finding] = []
        processed_ids = set()

        if to_enrich:
            self.progress.start("Triage & Enriching", total=len(to_enrich))
            enriched = 0
            last_logged_pct = 0
            for i, f in enumerate(to_enrich, 1):
                triage_pct = min(100, int(i * 100 / len(to_enrich)))
                if (
                    triage_pct >= 100
                    or (triage_pct >= 25
                        and triage_pct // 25 > last_logged_pct // 25)
                ):
                    logger.info(
                        "LLM triage: %d/%d (%d%%) processed",
                        i, len(to_enrich), triage_pct,
                    )
                    last_logged_pct = triage_pct
                processed_ids.add(id(f))

                try:
                    e = enrichment_results.get(id(f))
                    if e:
                        # fp_probability is diagnostic only in honest mode: it
                        # never overrides the model's categorical verdict nor
                        # silently drops a finding.
                        verdict = llm_verdict(e)

                        if should_drop_on_llm(e):
                            f.verdict = "FALSE_POSITIVE"
                            f.reasoning = clean_text(e.get("reasoning", "") or "")
                            f.filter_reason = "llm-triage"
                            dropped.append(f)
                            logger.info(
                                "LLM dropped False Positive: %s (%s)",
                                f.rule_id, f.reasoning
                            )
                            self.progress.update(current=i, detail=f"dropped {f.rule_id[:20]}")
                            continue

                        f.verdict = verdict if verdict in (
                            "TRUE_POSITIVE", "UNCERTAIN", "FALSE_POSITIVE",
                        ) else "UNCERTAIN"

                        impact = clean_text(e.get("impact", "") or "")
                        if impact:
                            f.impact = impact

                        rec = clean_text(e.get("recommendation", "") or "")
                        if rec:
                            f.mitigation = rec

                        llm_sev = (e.get("severity") or "").upper()
                        if llm_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                            current = (f.severity or "").upper()
                            order = {
                                "CRITICAL": 4, "HIGH": 3,
                                "MEDIUM": 2, "LOW": 1,
                                "INFO": 0, "UNKNOWN": 0,
                            }
                            if order.get(llm_sev, 0) > order.get(current, 0):
                                f.severity = llm_sev
                        enriched += 1
                except Exception as ex:
                    logger.debug("Enrich %s failed: %s", f.rule_id, ex)

                if (
                    f.verdict == "TRUE_POSITIVE"
                    and f.payload
                    and (f.severity or "").upper() in ("CRITICAL", "HIGH")
                ):
                    try:
                        llm_steps = self.llm.exploitation_steps(
                            vuln_type=(f.category or "finding"),
                            payload=f.payload,
                            evidence=f.evidence or f.description or "",
                            url=f.url or "",
                            field_name=f.field_name or "",
                        )
                    except Exception as ex:
                        logger.debug(
                            "LLM exploitation_steps failed for %s: %s",
                            f.rule_id, ex,
                        )
                        llm_steps = []

                    if llm_steps:
                        if f.exploitation_steps:
                            f.exploitation_steps = [
                                f.exploitation_steps[0], *llm_steps,
                            ]
                        else:
                            f.exploitation_steps = llm_steps
                        logger.debug(
                            "LLM steps generated for %s: %d step(s)",
                            f.rule_id, len(f.exploitation_steps),
                        )

                kept.append(f)
                self.progress.update(
                    current=i,
                    detail=(f.rule_id or "")[:30],
                )
            logger.info(
                "LLM triage complete: %d/%d (100%%); %d enriched, "
                "%d dropped", len(to_enrich), len(to_enrich),
                enriched, len(dropped),
            )
            self.progress.finish(
                f"100% — {enriched} enriched, {len(dropped)} dropped"
            )

        for f in findings:
            if id(f) not in processed_ids:
                kept.append(f)

        if target_host:
            repair = _make_host_repair(target_host)
            repaired = 0
            for f in kept:
                original_desc = f.description
                original_impact = f.impact
                original_mit = f.mitigation
                f.description = repair(f.description)
                f.impact = repair(f.impact)
                f.mitigation = repair(f.mitigation)
                if (
                    f.description != original_desc
                    or f.impact != original_impact
                    or f.mitigation != original_mit
                ):
                    repaired += 1
            if repaired:
                logger.info(
                    "LLM hostname repair: corrected %d finding(s) "
                    "(target=%s)",
                    repaired, target_host,
                )

        for f in kept:
            if (f.category or "") != "Cross-Site Scripting":
                continue
            if getattr(f, "severity_locked", False):
                continue
            conf = getattr(f, "confidence_score", None) or 0
            if conf >= 90:
                continue
            current = (f.severity or "").upper()
            if current in ("CRITICAL", "HIGH"):
                final_severity = severity_for(
                    current, evidence_type="visual", confidence_score=conf,
                )
                if not is_honest():
                    logger.debug(
                        "Capping reflected XSS %s from %s to %s "
                        "(confidence_score=%d < 90)",
                        f.rule_id, current, final_severity, conf,
                    )
                    f.severity = final_severity
                    f.severity_locked = True
                    f.cvss_score = 6.1

        return kept, dropped

    def _threshold_hit(
        self, findings: List[Finding],
        filtered_findings: Optional[List[Finding]] = None,
    ) -> bool:
        if not self.fail_dast_on:
            return False
        candidates = list(findings)
        if filtered_count_threshold_aware() and filtered_findings:
            # In honest mode a scan must not pass its gate while
            # high-severity probes were filtered/dropped, so filtered
            # findings are included in threshold accounting.
            candidates.extend(filtered_findings)
        for f in candidates:
            if meets_or_exceeds(f.severity, self.fail_dast_on):
                logger.info(
                    "Threshold (%s) reached: %s severity=%s",
                    self.fail_dast_on, f.rule_id, f.severity,
                )
                return True
        return False

    async def _run_pipeline(
        self, bm, target_url, target_host, scan_type,
    ) -> List[Finding]:
        from .browser.rate_limiter import RateLimiter

        rate = RateLimiter(
            rate_per_second=float(getattr(
                self.config, "requests_per_second", 5.0,
            )),
            burst=int(getattr(
                self.config, "request_burst", 10,
            )),
        )

        crawler = Crawler(bm, self.config)
        confirmer = FindingConfirmer(self.config)
        tester = DynamicTester(
            self.config, confirmer, self.llm, rate=rate,
            tech_stack=self.tech_stack,
        )
        library_check = ClientLibraryCheck(self.config)

        header_check = HeaderCheck(self.config)
        cookie_check = CookieCheck(self.config)
        csrf_check = CsrfCheck(self.config)
        cleartext_check = CleartextCheck(self.config)
        dir_check = DirListingCheck(self.config)
        backup_check = BackupFileCheck(self.config)
        info_check = InfoDisclosureCheck(self.config)
        redirect_check = OpenRedirectCheck(self.config)
        login_check = LoginSqliCheck(self.config, self.llm)

        # NEW — CORS + sensitive-data checks (page-scoped, GENERAL).
        cors_check = CorsCheck(self.config)
        response_data_check = ResponseDataCheck(self.config)

        host_header_check = HostHeaderCheck(self.config, confirmer)
        crlf_check = CrlfCheck(self.config, confirmer)
        graphql_check = GraphqlCheck(self.config, confirmer)
        jwt_check = JwtCheck(self.config, confirmer)
        deser_check = DeserializationCheck(self.config, confirmer)
        mass_assign_check = MassAssignmentCheck(self.config, confirmer)
        csv_check = CsvInjectionCheck(self.config, confirmer)
        proto_pollution_check = PrototypePollutionCheck(self.config, confirmer)
        log4shell_check = Log4shellCheck(self.config, confirmer)

        # Previously unwired checks — now registered so their logic runs.
        clickjacking_check = ClickjackingCheck(self.config)
        path_bypass_check = PathBypassCheck(self.config)
        reset_poisoning_check = PasswordResetPoisoningCheck(self.config)

        # Missing-attacks priority classes.
        upload_check = FileUploadCheck(self.config, confirmer=confirmer)
        jwt_alg_check = JwtAlgConfusionCheck(self.config, confirmer=confirmer)
        oauth_check = OAuthMisconfigCheck(self.config)
        websocket_check = WebSocketCheck(self.config)
        idor_check = IdorCheck(self.config, confirmer=confirmer)

        # Full DVWA menu + high-value gaps
        menu_checks = (
            RateLimitCheck(self.config),
            CaptchaCheck(self.config),
            WeakSessionCheck(self.config),
            SessionFixationCheck(self.config),
            DomXssCheck(self.config),
            StoredXssCheck(self.config),
            CspBypassCheck(self.config),
            ClientValidationCheck(self.config),
            BlindSqliInbandCheck(self.config),
            RaceConditionCheck(self.config),
        )

        # Legacy page checks used to bypass the taxonomy entirely, which
        # meant a strict ``custom`` profile still ran headers, backup-file
        # discovery, cleartext checks, etc. Run them through the same
        # gate as every other check. The spec predicates already honor
        # the enable_* config flags, so no separate flag checks are
        # needed here.
        legacy_pairs = (
            ("header", header_check),
            ("csrf", csrf_check),
            ("cookie", cookie_check),
            ("cleartext", cleartext_check),
            ("dir-listing", dir_check),
            ("backup-files", backup_check),
            ("info-disclosure", info_check),
            ("open-redirect", redirect_check),
            ("login-sqli", login_check),
            ("default-credentials", DefaultCredentialsCheck(self.config)),
        )
        legacy_checks = []
        for check_name, check in legacy_pairs:
            allowed, _ = self._taxonomy.should_run(
                check_name, self.tech_stack, self.config,
            )
            if allowed:
                legacy_checks.append(check)

        from .checks.api_fuzz_checks import ApiFuzzCheck
        if bool(getattr(self.config, "fuzz_enabled", False)):
            legacy_checks.append(ApiFuzzCheck(self.config))

        page_scoped_attack_checks = self._taxonomy.filter_checks(
            (
            host_header_check,
            crlf_check,
            graphql_check,
            jwt_check,
            deser_check,
            mass_assign_check,
            csv_check,
            proto_pollution_check,
            log4shell_check,
            cors_check,          # NEW
            response_data_check, # NEW
            clickjacking_check,
            path_bypass_check,
            reset_poisoning_check,
            upload_check,
            jwt_alg_check,
            oauth_check,
            websocket_check,
            idor_check,
            *menu_checks,
            ),
            self.tech_stack,
            self.config,
        )

        findings: List[Finding] = []
        pages = 0

        # Landing-page library SCA, before (and independent of) the
        # crawl. Previously ClientLibraryCheck only ran inside the
        # crawl loop, so a crawl that yielded zero pages -- e.g. an
        # F5/WAF block or error page on the start URL, as seen on
        # businessonline.eand.ae (pages_scanned=0, Wappalyzer still
        # reporting jQuery/jQuery UI/Dojo) -- silently produced no
        # vulnerable-library findings at all. The Wappalyzer versions
        # from tech-stack detection are resolved through the same
        # cascade; per-page runs later are de-duplicated by
        # (library, CVE) in _deduplicate().
        library_ok, library_reason = self._taxonomy.should_run(
            "client-library-check", self.tech_stack, self.config,
        )
        if library_ok:
            try:
                findings.extend(
                    await library_check.run(
                        bm.page, bm.context, target_url, target_host,
                    )
                )
                wapp_candidates = (
                    ClientLibraryCheck.candidates_from_wappalyzer(
                        getattr(self.tech_stack, "wappalyzer", {}),
                    )
                )
                if wapp_candidates:
                    findings.extend(
                        await library_check.check_candidates(
                            wapp_candidates, target_url,
                        )
                    )
            except Exception as e:
                logger.warning(
                    "Landing-page library check failed for %s: %s",
                    target_url, e,
                )
                self.warnings.append(
                    f"Landing-page client-library check failed: {e}"
                )
        else:
            logger.info(
                "Client-library check skipped: %s "
                "(quick profile disables it; use --profile normal)",
                library_reason,
            )

        parsed_target = urlparse(target_url)
        target_port = parsed_target.port or (
            443 if parsed_target.scheme == "https" else 80
        )

        max_pages = self.config.target_max_pages or None
        if max_pages:
            self.progress.start("Crawling", total=max_pages)
        else:
            self.progress.start("Crawling", count_only=True)

        _authenticated = bool(getattr(self, "_authenticated", False))
        _seeds = []
        if _authenticated:
            _success = ""
            try:
                _success = (
                    self.auth.login.success_url_contains
                    if self.auth and self.auth.login else ""
                ) or ""
            except Exception:
                _success = ""
            _seeds = build_auth_seeds(
                getattr(self, "_auth_landing_url", ""),
                target_url, _success,
            )
            logger.info(
                "Authenticated crawl seeds: %s", _seeds,
            )
        async for page in crawler.crawl(
            target_url, target_host, target_port,
            seed_urls=_seeds, authenticated=_authenticated,
        ):
            pages += 1
            url = page.url
            page_obj = bm.page
            self._record_page_time(page.response_time_ms)

            detail = (
                f"visited {crawler.visited_count} | "
                f"auth {getattr(crawler, 'auth_pages_visited', 0)} | "
                f"queued {crawler.queued} | "
                f"{_short_url(url)}"
            )
            self.progress.update(current=pages, detail=detail)

            try:
                page_checks: List = list(legacy_checks)
                page_checks.extend(page_scoped_attack_checks)

                findings.extend(
                    await self._run_page_checks(
                        page_checks, page_obj, bm.context, url,
                        target_host, rate,
                    )
                )

                injector_ok, _ = self._taxonomy.should_run(
                    "injector-stage", self.tech_stack, self.config,
                )
                if injector_ok:
                    findings.extend(
                        await tester.test_page(
                            page_obj, bm.context, url, scan_type,
                            target_host,
                        )
                    )
                    findings.extend(
                        await tester.test_url_params(
                            page_obj, bm.context, url, scan_type,
                            target_host,
                        )
                    )

                library_ok, _ = self._taxonomy.should_run(
                    "client-library-check", self.tech_stack, self.config,
                )
                if library_ok:
                    try:
                        findings.extend(
                            await library_check.run(
                                page_obj, bm.context, url, target_host,
                            )
                        )
                    except Exception as e:
                        logger.debug(
                            "Library check failed for %s: %s", url, e,
                        )
            except Exception as e:
                logger.warning(
                    "Checks failed for %s: %s", url, e,
                )
                continue

        self.progress.finish(
            f"crawled {pages} pages, "
            f"{crawler.discovered} unique links"
        )
        for _w in getattr(crawler, "warnings", []) or []:
            if _w not in self.warnings:
                self.warnings.append(_w)
        if getattr(self, "_authenticated", False) and not getattr(
            crawler, "auth_pages_visited", 0,
        ):
            _w = (
                "Authenticated session was established but the crawl "
                "reached no authenticated pages; login-protected "
                "coverage may be missing. Check the post-login "
                "landing URL and session persistence."
            )
            if not any("no authenticated pages" in x
                       for x in self.warnings):
                self.warnings.append(_w)
        logger.info(
            "Crawl pages=%d authenticated_pages=%d",
            pages, getattr(crawler, "auth_pages_visited", 0),
        )
        self._pages_scanned = pages
        self.truncated = crawler.truncated
        # timeout-warnings: propagate crawler limits to summary/GUI/report
        for _w in getattr(crawler, "warnings", []) or []:
            if _w not in self.warnings:
                self.warnings.append(_w)
        if self.truncated and not any(
            "Crawl stopped" in _w for _w in self.warnings
        ):
            self.warnings.append(
                "Crawl was truncated by a coverage limit: "
                "results are partial."
            )

        brute_ok, _ = self._taxonomy.should_run(
            "bruteforce-params", self.tech_stack, self.config,
        )
        if brute_ok:
            self.progress.start("Brute-forcing parameters")
            brute_findings = await self._run_bruteforce_params(
                bm, target_url, tester, confirmer, target_host,
                endpoints=list(crawler.visited_urls),
            )
            if brute_findings:
                findings.extend(brute_findings)
            self.progress.finish(f"{len(brute_findings)} injected")

        # XHR replay and API walkers are independent and request-only —
        # run them concurrently under the shared rate limiter.
        xhr_ok, _ = self._taxonomy.should_run(
            "xhr-scan", self.tech_stack, self.config,
        )
        api_ok, _ = self._taxonomy.should_run(
            "api-scan", self.tech_stack, self.config,
        )

        async def _xhr_task() -> List[Finding]:
            try:
                found = await self._run_xhr_scan(bm, crawler, confirmer)
                if found:
                    logger.info("XHR scan produced %d additional finding(s)", len(found))
                return found
            except Exception as e:
                logger.exception("XHR scan failed: %s", e)
                self.warnings.append(f"XHR scan failed: {e}")
                return []

        async def _api_task() -> List[Finding]:
            try:
                found = await self._run_api_scan(bm, target_url, confirmer)
                if found:
                    logger.info("API scan produced %d additional finding(s)", len(found))
                return found
            except Exception as e:
                logger.exception("API scan failed: %s", e)
                self.warnings.append(f"API scan failed: {e}")
                return []

        api_factories = []
        if xhr_ok:
            api_factories.append(_xhr_task)
        else:
            logger.debug("Profile %s: skipping XHR scan", self.config.profile)
        if api_ok:
            api_factories.append(_api_task)
        else:
            logger.debug("Profile %s: skipping API scan", self.config.profile)
        if api_factories:
            api_results = await gather_limited(
                api_factories, limit=len(api_factories), rate=rate,
            )
            for batch in api_results:
                if batch:
                    findings.extend(batch)

        return findings

    async def _run_xhr_scan(
        self, bm, crawler, confirmer: FindingConfirmer,
    ) -> List[Finding]:
        seen: set = set()
        unique: List[dict] = []
        for xhr in crawler.captured_xhr:
            key = self._xhr_dedup_key(xhr)
            if key in seen:
                continue
            seen.add(key)
            unique.append(xhr)

        if not unique:
            logger.info(
                "XHR: no captured endpoints (crawler saw %d XHRs)",
                len(crawler.captured_xhr),
            )
            return []

        logger.info(
            "XHR: %d captured, %d unique after dedup",
            len(crawler.captured_xhr), len(unique),
        )

        self.progress.start("XHR testing", total=len(unique))
        findings = []
        try:
            walker = XHRWalker(
                unique, self.config, confirmer,
            )
            findings = await walker.run(bm.context)
        finally:
            self.progress.finish(f"{len(findings)} findings")
        return findings

    @staticmethod
    def _xhr_dedup_key(xhr: dict) -> tuple:
        from urllib.parse import urlparse as _up, parse_qsl as _pql
        method = (xhr.get("method") or "GET").upper()
        url = xhr.get("url") or ""

        try:
            parsed = _up(url)
            param_names = ",".join(sorted(
                k for k, _ in _pql(parsed.query)
            ))
            url_template = f"{parsed.netloc}{parsed.path}?{param_names}"
        except Exception:
            url_template = url

        body = xhr.get("body")
        keys: tuple = ()
        if body:
            try:
                import json as _json
                stripped = body.lstrip()
                if stripped.startswith("{"):
                    keys = tuple(sorted(_json.loads(body).keys()))
            except Exception:
                keys = ()

        return (method, url_template, keys)

    async def _run_api_scan(
        self, bm, target_url: str, confirmer: FindingConfirmer,
    ) -> List[Finding]:
        import json as _json
        from urllib.parse import urlparse as _urlparse

        findings: List[Finding] = []

        self.progress.start("API discovery")
        spec = None
        try:
            spec = await discover_spec(target_url, bm.context)
        except Exception as e:
            logger.debug("Spec discovery failed: %s", e)

        if spec is not None:
            self.progress.finish(
                f"OpenAPI: {spec.endpoint_count} endpoints "
                f"({spec.version})"
            )
            self.progress.start("OpenAPI testing")
            try:
                walker = OpenAPIWalker(
                    spec, self.config, confirmer,
                )
                api_findings = await walker.run(bm.context)
                findings.extend(api_findings)
                self.progress.finish(
                    f"{len(api_findings)} findings"
                )
            except Exception as e:
                logger.exception("OpenAPI walker failed: %s", e)
                self.progress.finish("failed")
                self.warnings.append(
                    f"OpenAPI walker failed: {e}"
                )
        else:
            self.progress.finish("no spec found")

        parsed = _urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        gql_endpoint = None

        for path in (
            "/graphql", "/api/graphql", "/v1/graphql",
            "/query", "/api/query",
        ):
            endpoint = origin + path
            try:
                probe = await bm.context.request.post(
                    endpoint,
                    data=_json.dumps({
                        "query": "{__typename}",
                    }),
                    headers={
                        "Content-Type": "application/json",
                    },
                    timeout=5000,
                    max_redirects=0,
                )
                if probe.status != 200:
                    continue
                text = await probe.text()
                if "__typename" not in text:
                    continue
                gql_endpoint = endpoint
                break
            except Exception:
                continue

        if gql_endpoint:
            self.progress.banner(
                f"GraphQL endpoint found: {gql_endpoint}"
            )
            self.progress.start("GraphQL testing")
            try:
                walker = GraphQLWalker(
                    gql_endpoint, self.config, confirmer,
                )
                gql_findings = await walker.run(bm.context)
                findings.extend(gql_findings)
                self.progress.finish(
                    f"{len(gql_findings)} findings"
                )
            except Exception as e:
                logger.exception("GraphQL walker failed: %s", e)
                self.progress.finish("failed")
                self.warnings.append(
                    f"GraphQL walker failed: {e}"
                )

        return findings

    def _record_page_time(self, ms: int) -> None:
        self._response_times.append(ms)
        if len(self._response_times) < 8 or self.throttle_detected:
            return
        first = sorted(self._response_times[:3])
        last = sorted(self._response_times[-5:])
        first_med = first[len(first) // 2]
        last_med = last[len(last) // 2]
        if first_med < 1000 and last_med > 2000:
            self.throttle_detected = True
            logger.warning(
                "Throttle detected: %dms -> %dms",
                first_med, last_med,
            )
            self.warnings.append(
                "Target throttling detected (response times rose "
                f"{first_med}ms -> {last_med}ms): timing-based "
                "findings may be unreliable and coverage may be "
                "reduced."
            )

    def _deduplicate(
        self, findings: List[Finding],
    ) -> List[Finding]:
        grouped: Dict[str, Finding] = {}

        for f in findings:
            vuln_url = f.url or ""
            src_url = f.url or vuln_url
            dedup_url = dedup_key_for_url(vuln_url)
            dedup_src = dedup_key_for_url(src_url)

            rule_id = f.rule_id or ""
            category = f.category or ""

            is_site_wide = (
                any(
                    rule_id.startswith(p)
                    for p in _SITE_WIDE_PREFIXES
                )
                or category in _SITE_WIDE_TYPES
                or rule_id in _SITE_WIDE_TYPES
            )

            if category == "Vulnerable Library":
                lib = _extract_library_name(rule_id)
                cve = _extract_cve(f.evidence) or _extract_cve(
                    f.description
                )
                key = f"lib|{lib}|{cve}" if cve else f"lib|{lib}"
            elif is_site_wide:
                key = f"site|{rule_id}"
            elif category == "Insecure Cookie":
                key = f"cookie|{rule_id}"
            elif category == "CSRF":
                action = (
                    _extract_form_action(f.evidence)
                    or _extract_form_action(f.description)
                )
                norm = _normalize_form_action(action)
                if not norm:
                    norm = re.sub(
                        r"\s+", " ",
                        (f.evidence or "")[:200],
                    ).strip()
                else:
                    norm = dedup_key_for_url(norm)
                key = f"csrf|{rule_id}|{norm}"
            else:
                key = self._dedup_key_for_finding(
                    rule_id, dedup_url, f.field_name or "",
                )

            existing = grouped.get(key)
            if existing:
                logger.debug(
                    "DEDUP_MERGE [%s]: rule=%s url=%s field=%s "
                    "existing_rule=%s existing_urls=%d",
                    key, rule_id, dedup_url, f.field_name or "",
                    existing.rule_id,
                    len(existing.affected_urls),
                )
                if _sev_level(f.severity) > _sev_level(
                    existing.severity
                ):
                    existing.severity = f.severity
                    existing.description = f.description
                    existing.evidence = f.evidence
                    existing.confidence = f.confidence
                    existing.mitigation = f.mitigation
                    existing.exploitation_steps = (
                        f.exploitation_steps
                    )
                    existing.payload = f.payload
                    if (
                        not existing.poc_screenshot
                        and f.poc_screenshot
                    ):
                        existing.poc_screenshot = f.poc_screenshot

                for rid in (f.rule_id,) + tuple(
                    f.related_rule_ids or []
                ):
                    if (
                        rid
                        and rid != existing.rule_id
                        and rid not in existing.related_rule_ids
                    ):
                        existing.related_rule_ids.append(rid)
                if not existing.affected_urls:
                    existing.affected_urls = [existing.url or ""]
                existing_dedup = {
                    dedup_key_for_url(u)
                    for u in existing.affected_urls
                }
                if dedup_src not in existing_dedup:
                    existing.affected_urls.append(src_url)
                existing.occurrences += max(1, f.occurrences or 1)
            else:
                logger.debug(
                    "DEDUP_NEW [%s]: rule=%s url=%s field=%s",
                    key, rule_id, dedup_url, f.field_name or "",
                )
                f.affected_urls = [src_url]
                f.occurrences = 1
                grouped[key] = f

        for f in grouped.values():
            seen = set()
            unique: List[str] = []
            for u in f.affected_urls:
                k = dedup_key_for_url(u)
                if k in seen:
                    continue
                seen.add(k)
                unique.append(u)
            f.affected_urls = unique

        order = {
            "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
            "LOW": 3, "INFO": 4, "UNKNOWN": 5,
        }
        return sorted(
            grouped.values(),
            key=lambda x: order.get(x.severity, 5),
        )

    @staticmethod
    def _dedup_key_for_finding(
        rule_id: str, dedup_url: str, field_name: str,
    ) -> str:
        canonical = (rule_id or "").strip()
        if canonical.startswith("DAST:"):
            tail = canonical[len("DAST:"):]
            while ":" in tail:
                _, _, tail = tail.partition(":")
            canonical = "DAST:" + tail
        return (
            f"{canonical}|{dedup_url}|"
            f"{(field_name or '').strip()}"
        )

    def _write_reports(
        self,
        summary,
        target_host,
        output_pdf,
        write_html: bool = True,
        write_json: bool = True,
        write_pdf: bool = True,
    ) -> None:
        out_dir = Path(self.config.report_output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_host = (
            target_host.replace(".", "_").replace(":", "_")
            or "target"
        )
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")

        # One base path for PDF and JSON, so the machine-readable
        # export always lands next to the human report instead of
        # being derived from a path that may not exist this run.
        base_pdf = (
            Path(output_pdf) if output_pdf
            else out_dir / f"dast_report_{safe_host}_{ts}.pdf"
        )

        if write_html:
            html_path = base_pdf.with_suffix('.html')  # NO_OLLAMA_REPORT_OUTPUT
            html_path.write_text(
                HtmlReportGenerator(summary).generate(),
                encoding="utf-8",
            )
            logger.debug("HTML report: %s", html_path)

        if write_pdf:
            exec_summary = self._build_executive_summary(summary)
            DastReportGenerator(
                summary, executive_summary=exec_summary,
            ).generate(str(base_pdf))
            logger.debug("PDF report: %s", base_pdf)

        # The JSON export is the machine-readable source of truth for
        # CI and for tests/engine_bench. Always emit it when any report
        # is requested — a run that produces a SARIF/PDF with no JSON
        # cannot be diffed or benchmarked.
        if write_json:  # NO_OLLAMA_REPORT_OUTPUT exact formats
            json_path = base_pdf.with_suffix(".json")
            json_path.write_text(
                summary.to_json(), encoding="utf-8",
            )
            logger.debug("JSON export: %s", json_path)

    def _build_executive_summary(
        self, summary: ScanSummary,
    ) -> str:
        if not (self.llm and self.llm.available):
            return ""
        if summary.total_findings < 10:
            return ""

        confirmed_count = summary.verdict_counts.get(
            "TRUE_POSITIVE", 0,
        )

        reconciled = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0,
            "LOW": 0, "INFO": 0,
        }
        for f in summary.findings:
            sev = reconcile_severity(f)
            if sev in reconciled:
                reconciled[sev] += 1

        critical_types = sorted({
            _display_rule_for_summary(f.rule_id)
            for f in summary.findings
            if reconcile_severity(f) == "CRITICAL"
        })
        high_types = sorted({
            _display_rule_for_summary(f.rule_id)
            for f in summary.findings
            if reconcile_severity(f) == "HIGH"
        })
        critical_types = [
            _sanitize_prompt_token(t)
            for t in critical_types[:10]
        ]
        high_types = [
            _sanitize_prompt_token(t)
            for t in high_types[:10]
        ]

        try:
            raw = self.llm.executive_summary({
                "target": summary.target,
                "scan_date": summary.scan_date,
                "pages": summary.pages_scanned,
                "findings": confirmed_count,
                "critical": reconciled["CRITICAL"],
                "high": reconciled["HIGH"],
                "medium": reconciled["MEDIUM"],
                "low": reconciled["LOW"],
                "critical_list": critical_types,
                "high_list": high_types,
            })
        except Exception as e:
            logger.warning(
                "Executive summary generation failed: %s", e,
            )
            return ""

        if not raw:
            return ""

        paragraphs: List[str] = []
        for p in raw.split("\n\n"):
            p = p.strip()
            if not p:
                continue
            p = re.sub(
                r"^Paragraph\s*\d+\s*[:.\-]\s*", "",
                p, flags=re.IGNORECASE,
            )
            p = re.sub(
                r"^Para\s*\d+\s*[:.\-]\s*", "",
                p, flags=re.IGNORECASE,
            )
            if p:
                paragraphs.append(p)

        rule_name_repairs = {
            "graphql:sql": "GRAPHQL:SQLI",
            "graphql:sql vulnerability": "GRAPHQL:SQLI",
            "graphql:idor": "GRAPHQL:IDOR",
            "graphql:xss": "GRAPHQL:XSS",
            "graphql:xxs": "GRAPHQL:XSS",
            "xhr:xss": "XHR:XSS",
            "xhr:xxs": "XHR:XSS",
        }
        for wrong, right in rule_name_repairs.items():
            for p_i in range(len(paragraphs)):
                paragraphs[p_i] = re.sub(
                    re.escape(wrong), right, paragraphs[p_i],
                    flags=re.IGNORECASE,
                )

        def _content_words(s: str) -> set:
            return {
                w for w in re.findall(r"[a-z0-9]+", s.lower())
                if len(w) > 3
            }

        unique: List[str] = []
        for p in paragraphs:
            p_words = _content_words(p)
            if not p_words:
                continue
            is_dup = False
            for existing in unique:
                ex_words = _content_words(existing)
                if not ex_words:
                    continue
                overlap = len(p_words & ex_words)
                ratio = overlap / min(len(p_words), len(ex_words))
                if ratio > 0.7:
                    is_dup = True
                    break
            if not is_dup:
                unique.append(p)

        if len(unique) < 3:
            return ""

        joined = "\n\n".join(unique[:3])
        joined = _repair_target_hostname(joined, summary.target)
        return joined


def _sanitize_prompt_token(text: str, max_len: int = 60) -> str:
    if not text:
        return ""
    clean = re.sub(r"[^A-Za-z0-9_:\- ]", "", str(text))
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]


def _repair_target_hostname(text: str, target: str) -> str:
    if not text or not target:
        return text
    try:
        real_host = urlparse(target).hostname or ""
    except Exception:
        return text
    if not real_host:
        return text
    real_lower = real_host.lower()

    domain_re = re.compile(
        r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE,
    )

    def _fix(m: re.Match) -> str:
        candidate = m.group(1).lower()
        if candidate == real_lower:
            return m.group(1)
        if len(candidate) < 6 or "." not in candidate:
            return m.group(1)
        if abs(len(candidate) - len(real_lower)) > 4:
            return m.group(1)
        if _levenshtein(candidate, real_lower) <= 4:
            return real_host
        return m.group(1)

    return domain_re.sub(_fix, text)


def _sev_level(sev: str) -> int:
    return {
        "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2,
        "LOW": 1, "INFO": 0, "UNKNOWN": 0,
    }.get(str(sev).upper(), 0)


def _display_rule_for_summary(rule_id: str) -> str:
    if not rule_id:
        return "finding"
    readable = {
        "LOGIN-SQLI:auth-bypass": "login SQL injection",
        "CSRF:missing-token": "missing CSRF token",
        "COOKIE:missing-secure": "cookie missing Secure flag",
        "COOKIE:missing-secure:session":
            "session cookie missing Secure flag",
        "COOKIE:missing-secure:other":
            "cookie missing Secure flag",
        "COOKIE:missing-httponly": "cookie missing HttpOnly flag",
        "COOKIE:missing-httponly:session":
            "session cookie missing HttpOnly flag",
        "COOKIE:missing-httponly:other":
            "cookie missing HttpOnly flag",
        "COOKIE:missing-samesite": "cookie missing SameSite",
        "COOKIE:missing-samesite:session":
            "session cookie missing SameSite",
        "COOKIE:missing-samesite:other":
            "cookie missing SameSite",
        "HEADER:content-security-policy":
            "missing Content-Security-Policy header",
        "HEADER:strict-transport-security":
            "missing Strict-Transport-Security header",
        "HEADER:x-frame-options":
            "missing X-Frame-Options header",
        "HEADER:x-content-type-options":
            "missing X-Content-Type-Options header",
        "HEADER:referrer-policy":
            "missing Referrer-Policy header",
        "HEADER:permissions-policy":
            "missing Permissions-Policy header",
        "HEADER:server-version":
            "server version disclosure",
        "OPEN-REDIRECT:url": "open redirect",
        "DIR-LISTING:enabled": "directory listing enabled",
        "INFO-DISCLOSURE": "information disclosure",
        "DAST:HOST_HEADER-CONFIRMED": "host header injection",
        "DAST:CRLF-CONFIRMED": "CRLF injection",
        "DAST:GRAPHQL_INTROSPECTION-CONFIRMED":
            "GraphQL introspection enabled",
        "DAST:JWT_NONE-CONFIRMED":
            "JWT none-algorithm accepted",
        "DAST:DESERIALIZATION-CONFIRMED":
            "insecure deserialization",
        "DAST:MASS_ASSIGNMENT-CONFIRMED": "mass assignment",
        "DAST:CSV_INJECTION-CONFIRMED":
            "CSV formula injection",
        "DAST:PROTOTYPE_POLLUTION-CONFIRMED":
            "prototype pollution",
        "DAST:LOG4SHELL-PROBABLE":
            "Log4Shell / JNDI injection",
        "CORS:evil-origin-credentials":                # NEW
            "CORS allows credentials from any origin",
        "SENSITIVE-DATA:stripe-live-key":              # NEW
            "live Stripe key leaked in response",
        "SENSITIVE-DATA:aws-access-key":               # NEW
            "AWS access key leaked in response",
        "SENSITIVE-DATA:github-pat":                   # NEW
            "GitHub token leaked in response",
        "SENSITIVE-DATA:private-key":                  # NEW
            "private key leaked in response",
    }
    if rule_id in readable:
        return readable[rule_id]

    if rule_id.startswith("DAST:") and rule_id.endswith(
        "-CONFIRMED"
    ):
        vt = rule_id[len("DAST:"):-len("-CONFIRMED")]
        return f"{vt.lower()} vulnerability"

    if rule_id.startswith("CLIENT-LIB:"):
        lib = rule_id[len("CLIENT-LIB:"):]
        return f"vulnerable library {lib}"

    name = rule_id
    for prefix in ("DAST:", "SAST:", "SCA:", "SECRET:"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    return (
        name.replace("-CONFIRMED", "")
        .replace("_", " ")
        .replace("-", " ")
        .strip()
    )


# Paths that are static files or documentation. Kept as a shared URL
# classifier for callers that need to skip non-dynamic resources.
_STATIC_ASSET_EXTENSIONS = (
    ".md", ".markdown", ".txt", ".rst", ".adoc", ".pdf",
    ".css", ".js", ".mjs", ".map", ".json", ".xml", ".csv",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".zip", ".gz", ".tar",
    ".mp4", ".mp3", ".webm", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx",
)


def _is_static_asset_url(url: str) -> bool:
    try:
        path = urlparse(url).path.lower()
    except Exception:
        return False
    return path.endswith(_STATIC_ASSET_EXTENSIONS)


async def _page_is_html(page_obj) -> bool:
    """False when the loaded document is not an HTML page.

    Uses ``document.contentType`` rather than a second network request.
    Any failure is treated as HTML (fail open) so a browser quirk never
    silently disables active testing.
    """
    try:
        ctype = str(await page_obj.evaluate(
            "() => document.contentType || ''"
        )).lower()
    except Exception:
        return True
    if not ctype:
        return True
    return ctype.startswith("text/html") or "xhtml" in ctype


def _short_url(url: str, max_len: int = 40) -> str:
    try:
        p = urlparse(url)
        host = p.hostname or ""
        path = p.path or "/"
        short = f"{host}{path}"
        return (
            short if len(short) <= max_len
            else short[: max_len - 3] + "..."
        )
    except Exception:
        return url[:max_len]