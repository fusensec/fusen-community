"""Default page / admin panel / config file discovery."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

_DATA_PATH = Path(__file__).parent.parent / "data" / "default_pages.yaml"

_DEFAULT_TIMEOUT_MS = 5000
_DEFAULT_CONCURRENCY = 20
_DEFAULT_MAX_REQUESTS = 300
_STACK_CONFIDENCE_FLOOR = 80
_TRIAGE_SNIPPET_MAX = 600

# Files whose presence is normal and whose contents are meant to be
# public. Telling a customer to "restrict /robots.txt behind
# authentication" is wrong advice and makes the report look careless.
_PUBLIC_METADATA_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
)


def _default_mitigation(path: str) -> str:
    p = (path or "").lower()
    if p in _PUBLIC_METADATA_PATHS or "/.well-known/" in p:
        return (
            "No action is required for this file unless it lists "
            "internal paths. Review the contents and remove entries "
            "that disclose unreleased features, admin areas, or "
            "staging hosts."
        )
    return (
        f"Restrict access to {path}. If required in production, "
        f"place it behind authentication."
    )
_SHAPE_HASH_LEN = 2048


# =====================================================================
# Signature and heuristic detection
# =====================================================================
_WAF_BLOCK_SIGNATURES = (
    "the requested url was rejected",
    "your support id is",
    "cloudflare ray id",
    "attention required! | cloudflare",
    "ddos protection by",
    "incapsula incident id",
    "request unsuccessful. incapsula",
    "modsecurity",
    "request blocked",
    "web application firewall",
    "not acceptable!",
    "security policy",
    "you don't have permission to access",
    "reference #",
    "please enable javascript and cookies to continue",
    "the requested url could not be retrieved",
    "access denied",
)


def _is_waf_block_page(body: str) -> bool:
    """Detect known WAF block pages that return 200 OK."""
    if not body:
        return False
    head = body[:4096].lower()
    return any(sig in head for sig in _WAF_BLOCK_SIGNATURES)


def _is_xml_error(body: str) -> bool:
    """Detect XML error responses (Azure, IIS, custom APIs) returned as 200 OK."""
    if not body:
        return False
    head = body[:2048].strip().lower()
    if (
        "<error><code>" in head
        or "invaliduri" in head
        or "the requested uri does not represent any resource" in head
    ):
        return True
    if head.startswith("<?xml") or head.startswith("<response") or head.startswith("<error"):
        if any(tag in head for tag in ("<retcode>", "<errorcode>", "<error>", "<fault>", "<desc>")):
            if any(
                msg in head
                for msg in ("expired", "relogin", "unauthorized", "forbidden",
                            "invalid", "failed", "error", "denied")
            ):
                return True
    return False


def _is_placeholder_body(body: str) -> bool:
    """Detect garbage/placeholder pages (e.g. 50 repeating 'X' characters)."""
    if not body or len(body) < 20:
        return False
    stripped = "".join(body.split())
    if len(stripped) > 20:
        if len(set(stripped.lower())) <= 2:
            return True
    return False


# =====================================================================
# Body helpers (new)
# =====================================================================
_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_RE = re.compile(r"<script[^>]*>.*?</script>", re.S | re.I)
_STYLE_RE = re.compile(r"<style[^>]*>.*?</style>", re.S | re.I)
_WS_RE = re.compile(r"\s+")

_LOGIN_PAGE_INDICATORS = (
    'type="password"', "type='password'",
    'name="username"', 'name="user"', 'name="email"', 'name="login"',
    'id="username"', 'id="password"', 'id="user"',
    'action="/login', 'action="/signin', 'action="/auth',
    'action="/session', 'action="/account/login',
)

_SPA_SHELL_INDICATORS = (
    'id="root"', 'id="app"', 'id="__next"', 'id="__nuxt"',
    'window.__NEXT_DATA__', 'window.__NUXT__',
    'data-reactroot', 'ng-version=',
)


def _snippet_for_triage(body: str, max_len: int = _TRIAGE_SNIPPET_MAX) -> str:
    """Return a script/style-stripped excerpt for LLM triage."""
    if not body:
        return ""
    s = _SCRIPT_RE.sub(" ", body)
    s = _STYLE_RE.sub(" ", s)
    s = _TAG_RE.sub(" ", s)
    s = _WS_RE.sub(" ", s).strip()
    return s[:max_len]


def _body_shape_hash(body: str) -> str:
    """Stable fingerprint of the body shape for soft-404 comparison.

    Two different paths that resolve to the same catch-all template
    produce the same shape hash even when their raw sizes differ
    slightly (e.g. the path is echoed in a breadcrumb).
    """
    if not body:
        return ""
    s = _TAG_RE.sub(" ", body)
    s = _WS_RE.sub(" ", s).strip()
    return hashlib.sha256(
        s[:_SHAPE_HASH_LEN].encode("utf-8", errors="ignore")
    ).hexdigest()[:16]


def _looks_like_login_page(body: str) -> bool:
    """True if the body is a login form (username + password)."""
    if not body:
        return False
    head = body[:16384].lower()
    if "<form" not in head:
        return False
    has_password = (
        'type="password"' in head or "type='password'" in head
    )
    if not has_password:
        return False
    return any(t in head for t in _LOGIN_PAGE_INDICATORS)


def _looks_like_spa_shell(body: str) -> bool:
    """True if the body looks like a JS-rendered SPA root shell."""
    if not body:
        return False
    head = body[:16384]
    return any(t in head for t in _SPA_SHELL_INDICATORS)


# =====================================================================
# Categories and redirect helpers
# =====================================================================
_PROTECTED_AWARE_CATEGORIES = frozenset({
    "admin_panel",
    "database_admin",
    "setup_page",
})

_LOGIN_REDIRECT_TOKENS = (
    "login", "signin", "sign-in", "sign_in",
    "auth", "sso", "adfs", "oauth", "saml",
)


def _is_login_page_path(path: str) -> bool:
    return "login" in (path or "").lower()


def _redirect_points_to_same_resource(requested_path: str, location: str) -> bool:
    orig = (requested_path or "").strip().rstrip("/").lower()
    if not orig:
        return False
    try:
        loc_path = urlparse(location or "").path or ""
    except Exception:
        return False
    loc = loc_path.strip().rstrip("/").lower()
    if not loc:
        return False
    orig_first = orig.lstrip("/").split("/", 1)[0]
    loc_first = loc.lstrip("/").split("/", 1)[0]
    if not orig_first or not loc_first:
        return False
    return orig_first == loc_first


def _load_path_list(config) -> List[Dict[str, Any]]:
    import yaml

    entries: List[Dict[str, Any]] = []
    if _DATA_PATH.exists():
        try:
            data = yaml.safe_load(_DATA_PATH.read_text(encoding="utf-8")) or []
            if isinstance(data, list):
                entries = [e for e in data if isinstance(e, dict)]
        except Exception as e:
            logger.warning("Could not load default_pages.yaml: %s", e)

    if getattr(config, "default_pages_quick_mode", False):
        entries = [e for e in entries if e.get("quick") is True]

    for path in getattr(config, "default_pages_extra", []) or []:
        if isinstance(path, str) and path.startswith("/"):
            entries.append({
                "path": path, "category": "custom", "title": f"Custom path: {path}",
                "severity": "MEDIUM", "cwe": "CWE-200", "quick": False,
            })

    max_n = int(getattr(config, "default_pages_max_requests", _DEFAULT_MAX_REQUESTS))
    return entries[:max_n]


def _filter_by_stack(entries: List[Dict[str, Any]], tech_stack) -> List[Dict[str, Any]]:
    if tech_stack is None or not tech_stack.has_any_signal():
        return entries
    confident: set[str] = set()
    for lang, conf in tech_stack.languages.items():
        if conf >= _STACK_CONFIDENCE_FLOOR:
            confident.add(lang)
    for fw, conf in tech_stack.frameworks.items():
        if conf >= _STACK_CONFIDENCE_FLOOR:
            confident.add(fw)
            fw_to_lang = {
                "laravel": "php", "symfony": "php", "wordpress": "php",
                "drupal": "php", "magento": "php", "joomla": "php",
                "codeigniter": "php", "cakephp": "php",
                "spring": "java", "struts": "java", "jsf": "java", "grails": "java",
                "django": "python", "flask": "python", "rails": "ruby",
                "aspnet": "csharp", "express": "node", "nextjs": "node",
                "nuxt": "node",
            }
            lang = fw_to_lang.get(fw)
            if lang:
                confident.add(lang)
    if not confident:
        return entries
    out: List[Dict[str, Any]] = []
    for entry in entries:
        required = entry.get("stack")
        if not required or required in confident:
            out.append(entry)
    return out


def _matches_markers(
    body: str, spec: Dict[str, Any], actual_content_type: str = "",
) -> bool:
    """Verify the response body looks like the requested file."""
    if not body:
        return False

    markers = spec.get("markers") or []
    not_markers = spec.get("not_markers") or []
    head = body[:32000].lower()
    actual_ct = (actual_content_type or "").lower()
    path = spec.get("path", "").lower()

    # Layer 1: Disqualifiers
    for nm in not_markers:
        if nm and nm.lower() in head:
            return False

    # Layer 2: Explicit markers
    if markers:
        for m in markers:
            if m and m.lower() in head:
                return True
        return False

    # Layer 3: Implicit shape checks (config files / backups)
    if path.endswith((".env", ".json", ".yml", ".yaml", ".zip",
                      ".tar.gz", ".sql")):
        if "html" in actual_ct or "xml" in actual_ct:
            return False
        if path.endswith(".json"):
            stripped = body.lstrip()
            if not (stripped.startswith("{") or stripped.startswith("[")):
                return False
        if path.endswith(".env"):
            if "<" in body and ">" in body:
                return False

    # Layer 4: Content-Type match if declared
    expected_ct = spec.get("content_type", "").lower()
    if expected_ct:
        return expected_ct in actual_ct

    # Layer 5: fallback (kept as True for backward-compat; the
    # protected-aware guards run before this path).
    return True


def _is_soft_404(
    status: int, body: str, headers: Dict[str, str],
    baseline: Optional[Dict[str, Any]],
) -> bool:
    if baseline is None:
        return False
    try:
        base_status = int(baseline.get("status", 0))
        base_size = int(baseline.get("size", 0))
    except (TypeError, ValueError):
        return False

    if status != base_status:
        return False

    size = len(body)
    if size > 1024 and base_size > 0:
        delta = abs(size - base_size) / base_size
        if delta < 0.10:
            return True

    ctype = (headers.get("content-type", "") or "").lower()
    base_ctype = (baseline.get("content_type", "") or "").lower()
    if ctype and ctype == base_ctype and "text/html" in ctype:
        if size > 1024 and base_size > 1024:
            delta = abs(size - base_size) / base_size
            if delta < 0.15:
                return True

    # Structural similarity: same tag-stripped shape = same template
    base_shape = baseline.get("body_shape")
    if base_shape:
        if _body_shape_hash(body) == base_shape:
            return True

    return False


class DefaultPagesCheck(BaseCheck):
    name = "default-pages"

    def __init__(self, config, rate=None, tech_stack=None) -> None:
        super().__init__(config)
        self._already_ran = False
        self._rate = rate
        self.tech_stack = tech_stack
        self._candidates: Optional[List[Dict[str, Any]]] = None

    async def run(self, page: Page, context: BrowserContext,
                  url: str, target_host: str) -> List[Finding]:
        if self._already_ran:
            return []
        if not getattr(self.config, "enable_default_pages_check", True):
            return []
        self._already_ran = True
        try:
            return await self._discover(context, url)
        except Exception as e:
            logger.exception("Default pages discovery failed: %s", e)
            return []

    async def _discover(self, context: BrowserContext, url: str) -> List[Finding]:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        if self._candidates is None:
            raw = _load_path_list(self.config)
            self._candidates = _filter_by_stack(raw, self.tech_stack)

        if not self._candidates:
            return []

        timeout_ms = int(getattr(self.config, "default_pages_timeout_ms",
                                 _DEFAULT_TIMEOUT_MS))
        concurrency = int(getattr(self.config, "default_pages_concurrency",
                                 _DEFAULT_CONCURRENCY))

        baseline = await self._fetch_baseline(context, origin, timeout_ms)
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _probe(spec: Dict[str, Any]):
            async with sem:
                return await self._probe_one(
                    context, origin, spec, baseline, timeout_ms,
                )

        results = await asyncio.gather(
            *[_probe(s) for s in self._candidates],
            return_exceptions=True,
        )
        return [r for r in results if isinstance(r, Finding)]

    async def _fetch_baseline(self, context: BrowserContext,
                              origin: str, timeout_ms: int
                              ) -> Optional[Dict[str, Any]]:
        baseline_paths = [
            f"/fusen-{secrets.token_hex(8)}/",
            f"/fusen-{secrets.token_hex(8)}.txt",
        ]
        for p in baseline_paths:
            try:
                r = await context.request.get(
                    origin + p, timeout=timeout_ms, max_redirects=0,
                )
                body = await r.text()
                return {
                    "status": r.status,
                    "size": len(body),
                    "content_type": (
                        r.headers.get("content-type", "") or ""
                    ).lower(),
                    "body_shape": _body_shape_hash(body),
                    "is_login": _looks_like_login_page(body),
                    "is_spa": _looks_like_spa_shell(body),
                }
            except Exception:
                continue
        return None

    async def _probe_one(
        self,
        context: BrowserContext,
        origin: str,
        spec: Dict[str, Any],
        baseline: Optional[Dict[str, Any]],
        timeout_ms: int,
    ) -> Optional[Finding]:
        path = spec.get("path", "")
        if not path or not path.startswith("/"):
            return None

        if self._rate is not None:
            try:
                await self._rate.acquire()
            except Exception:
                pass

        try:
            resp = await context.request.get(
                origin + path, timeout=timeout_ms, max_redirects=0,
            )
            body = await resp.text()
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status = resp.status
        except Exception:
            return None

        # --- STATUS TRIAGE ---
        if status in (404, 410, 451, 403) or status >= 500:
            return None
        if _is_soft_404(status, body, headers, baseline):
            return None

        # --- FALSE POSITIVE DEFENSE ---
        if _is_waf_block_page(body):
            logger.debug("Skipping WAF block page returned for %s", path)
            return None
        if _is_xml_error(body):
            logger.debug("Skipping XML error page returned for %s", path)
            return None
        if _is_placeholder_body(body):
            logger.debug("Skipping placeholder/garbage body returned for %s", path)
            return None

        category = (spec.get("category") or "").lower()
        protected_aware = (
            category in _PROTECTED_AWARE_CATEGORIES
            and not _is_login_page_path(path)
        )

        protected = False
        actual_content_type = headers.get("content-type", "")

        if status == 401:
            if not protected_aware:
                return None
            if baseline and baseline.get("status") == 401:
                return None
            protected = True

        elif 300 <= status < 400:
            location = headers.get("location", "") or ""
            if not location:
                return None
            if not _redirect_points_to_same_resource(path, location):
                return None
            if not any(tok in location.lower()
                       for tok in _LOGIN_REDIRECT_TOKENS):
                return None
            if not protected_aware:
                return None
            protected = True

        # --- NEW: catch-all / SPA / login-page guards ---------------
        # When the YAML for a protected-aware path declares no
        # explicit markers, a login form or SPA shell is almost
        # certainly the catch-all route. Skip it.
        if protected_aware and not spec.get("markers"):
            if _looks_like_login_page(body):
                logger.debug(
                    "Skipping %s: response is a login page, "
                    "not a %s", path, category,
                )
                return None
            # Only treat as SPA shell when the baseline is not ALSO
            # an SPA shell (otherwise it's just the real app served
            # for every path, which the soft-404 already caught).
            if _looks_like_spa_shell(body) and not (
                baseline and baseline.get("is_spa")
            ):
                logger.debug(
                    "Skipping %s: response is an SPA shell, "
                    "not a %s", path, category,
                )
                return None

        if not protected:
            if not _matches_markers(body, spec, actual_content_type):
                return None

        severity = (spec.get("severity") or "MEDIUM").upper()
        if protected and severity in ("CRITICAL", "HIGH"):
            severity = "MEDIUM"

        # --- NEW: evidence includes a body excerpt ------------------
        snippet = _snippet_for_triage(body)
        markers_declared = spec.get("markers") or []
        markers_line = (
            f"Markers configured: {markers_declared}"
            if markers_declared
            else "Markers configured: (none - heuristic match)"
        )
        evidence = (
            f"Target: {origin}{path}\n"
            f"Status: HTTP {status}\n"
            f"Content-Type: {actual_content_type or 'unknown'}\n"
            f"Body size: {len(body)} bytes\n"
            f"{markers_line}\n"
            + ("Protected (auth required)\n" if protected else "")
            + f"Body excerpt (first {_TRIAGE_SNIPPET_MAX} chars):\n"
            + f"{snippet}"
        )

        return Finding(
            source=FindingSource.DAST.value,
            rule_id=(
                f"DEFAULT-PAGE:{spec.get('category', 'default')}:"
                f"{path.strip('/').replace('/', '-')}"
            ),
            category="Default Page Exposure",
            url=origin + path,
            severity=severity,
            confidence="MEDIUM" if protected else "HIGH",
            confidence_score=70 if protected else 90,
            cwe=[spec.get("cwe") or "CWE-200"],
            owasp=["A05:2021"],
            description=(
                spec.get("description")
                or spec.get("title")
                or f"Exposed {path}"
            ),
            evidence=evidence,
            evidence_type=EvidenceType.VISUAL.value,
            mitigation=(
                spec.get("mitigation")
                or _default_mitigation(path)
            ),
            verdict="TRUE_POSITIVE",
            affected_urls=[origin + path],
        )