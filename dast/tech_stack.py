"""Host-level tech stack fingerprinting.

Runs once per target, at scan start. Uses seven layers, in order:

  1. HTTP headers and cookies (custom signatures)
  2. Raw HTML, meta tags, and asset paths
  3. Network-captured assets (scripts and stylesheets)
  4. JavaScript runtime (window.* object inspection)
  5. Error-page probing (multi-extension requests)
  6. Wappalyzer second pass (1400+ fingerprints, offline)
  7. Cloud / AI provider detection from headers, cookies,
     HTML assets, and error pages (NEW in this revision)

Layers 6 and 7 feed the same TechStack. Cloud detection produces
``TechStack.cloud_provider`` and AI detection produces
``TechStack.ai_frameworks``. Both feed the engine detection (see
``dast/exploit/version_match.py``) and the per-page classifier
boost tables (see ``dast/injectors/page_context.py``).
"""
from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


# =====================================================================
# Result Object
# =====================================================================
@dataclass
class TechStack:
    languages: Dict[str, int] = field(default_factory=dict)
    frameworks: Dict[str, int] = field(default_factory=dict)
    cms: Optional[str] = None
    servers: List[str] = field(default_factory=list)
    waf: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    probed: bool = False

    # NEW: cloud provider and AI frameworks
    cloud_provider: Optional[str] = None
    ai_frameworks: Dict[str, int] = field(default_factory=dict)

    wappalyzer: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def add_language(self, name: str, confidence: int, why: str) -> None:
        prev = self.languages.get(name, 0)
        if confidence > prev:
            self.languages[name] = min(100, confidence)
        self.evidence.append(f"lang:{name}={confidence} ({why})")

    def add_framework(self, name: str, confidence: int, why: str) -> None:
        prev = self.frameworks.get(name, 0)
        if confidence > prev:
            self.frameworks[name] = min(100, confidence)
        self.evidence.append(f"fw:{name}={confidence} ({why})")

    def add_cloud(self, name: str, confidence: int, why: str) -> None:
        if not self.cloud_provider or confidence >= 80:
            self.cloud_provider = name
        self.evidence.append(f"cloud:{name}={confidence} ({why})")

    def add_ai(self, name: str, confidence: int, why: str) -> None:
        prev = self.ai_frameworks.get(name, 0)
        if confidence > prev:
            self.ai_frameworks[name] = min(100, confidence)
        self.evidence.append(f"ai:{name}={confidence} ({why})")

    def primary_language(self) -> Optional[str]:
        if not self.languages:
            return None
        return max(self.languages, key=self.languages.get)

    def has_language(self, *names: str) -> bool:
        return any(n in self.languages for n in names)

    def has_framework(self, *names: str) -> bool:
        return any(n in self.frameworks for n in names)

    def has_any_signal(self) -> bool:
        return bool(
            self.languages or self.frameworks or self.cms
            or self.wappalyzer or self.cloud_provider
            or self.ai_frameworks
        )

    def summary(self) -> str:
        parts: List[str] = []
        if self.languages:
            langs = sorted(self.languages, key=self.languages.get, reverse=True)
            parts.append("langs=" + ",".join(langs))
        if self.frameworks:
            fws = sorted(self.frameworks, key=self.frameworks.get, reverse=True)
            parts.append("frameworks=" + ",".join(fws))
        if self.cms:
            parts.append(f"cms={self.cms}")
        if self.waf:
            parts.append(f"waf={self.waf}")
        if self.cloud_provider:
            parts.append(f"cloud={self.cloud_provider}")
        if self.ai_frameworks:
            ai = sorted(self.ai_frameworks, key=self.ai_frameworks.get, reverse=True)
            parts.append("ai=" + ",".join(ai))
        if self.wappalyzer:
            names = sorted(self.wappalyzer)[:5]
            parts.append(f"wapp={len(self.wappalyzer)} ({','.join(names)})")
        return " ".join(parts) or "unknown"


# =====================================================================
# Signature Tables
# =====================================================================
_COOKIE_SIGNATURES = (
    (re.compile(r"^phpsessid$"), "php", "language", 95),
    (re.compile(r"^laravel_session$"), "laravel", "framework", 95),
    (re.compile(r"^laravel$"), "laravel", "framework", 80),
    (re.compile(r"^ci_session$"), "codeigniter", "framework", 95),
    (re.compile(r"^cakephp$"), "cakephp", "framework", 90),
    (re.compile(r"^symfony"), "symfony", "framework", 90),
    (re.compile(r"^wordpress_"), "wordpress", "cms", 95),
    (re.compile(r"^wp-settings"), "wordpress", "cms", 95),
    (re.compile(r"^jsessionid$"), "java", "language", 95),
    (re.compile(r"^jsf"), "jsf", "framework", 90),
    (re.compile(r"^struts"), "struts", "framework", 90),
    (re.compile(r"^spring"), "spring", "framework", 85),
    (re.compile(r"^remember-me$"), "spring", "framework", 80),
    (re.compile(r"^asp\.net_sessionid$"), "csharp", "language", 95),
    (re.compile(r"^\.aspxauth$"), "csharp", "language", 90),
    (re.compile(r"^\.aspnetcore"), "csharp", "language", 90),
    (re.compile(r"^arrafinity$"), "csharp", "language", 75),
    (re.compile(r"^_rails_session$"), "rails", "framework", 95),
    (re.compile(r"^_session_id$"), "rails", "framework", 90),
    (re.compile(r"^django_"), "django", "framework", 90),
    (re.compile(r"^csrftoken$"), "django", "framework", 80),
    (re.compile(r"^sessionid$"), "django", "framework", 60),
    (re.compile(r"^_session$"), "flask", "framework", 60),
    (re.compile(r"^connect\.sid$"), "express", "framework", 90),
    (re.compile(r"^next-auth"), "nextjs", "framework", 90),
    (re.compile(r"^__next_hmr"), "nextjs", "framework", 85),
    (re.compile(r"^__host-next-auth"), "nextjs", "framework", 85),
    (re.compile(r"^cf_clearance$"), "cloudflare-waf", "waf", 80),
    (re.compile(r"^__cf_bm$"), "cloudflare-waf", "waf", 80),
    (re.compile(r"^incap_ses_"), "imperva", "waf", 90),
    (re.compile(r"^visid_incap_"), "imperva", "waf", 90),
    (re.compile(r"^_abck$"), "akamai", "waf", 80),
    # --- NEW: cloud provider cookies ---
    (re.compile(r"^awsalb(cors)?$"), "aws", "cloud", 85),
    (re.compile(r"^arraffinity"), "azure", "cloud", 85),
    (re.compile(r"kubernetes|k8s"), "kubernetes", "cloud", 85),
)

_HEADER_SIGNATURES = (
    ("x-powered-by", re.compile(r"\bphp\b", re.I), "php", "language", 90),
    ("x-powered-by", re.compile(r"express", re.I), "express", "framework", 90),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "csharp", "language", 90),
    ("x-powered-by", re.compile(r"servlet", re.I), "java", "language", 85),
    ("x-powered-by", re.compile(r"next\.js", re.I), "nextjs", "framework", 90),
    ("x-powered-by", re.compile(r"nuxt", re.I), "nuxt", "framework", 90),
    ("x-aspnet-version", re.compile(r".", re.I), "csharp", "language", 95),
    ("x-aspnetmvc-version", re.compile(r".", re.I), "csharp", "language", 90),
    ("x-generator", re.compile(r"wordpress\s+(\d)", re.I), "wordpress", "cms", 95),
    ("x-generator", re.compile(r"drupal\s+(\d)", re.I), "drupal", "cms", 95),
    ("x-generator", re.compile(r"joomla", re.I), "joomla", "cms", 95),
    ("x-generator", re.compile(r"ghost", re.I), "ghost", "cms", 90),
    ("x-generator", re.compile(r"hugo", re.I), "hugo", "static_site", 90),
    ("x-drupal-cache", re.compile(r".", re.I), "drupal", "cms", 95),
    ("x-drupal-dynamic-cache", re.compile(r".", re.I), "drupal", "cms", 95),
    ("x-shopify-stage", re.compile(r".", re.I), "shopify", "cms", 95),
    ("x-magento-cache-debug", re.compile(r".", re.I), "magento", "cms", 95),
    ("x-litespeed-cache", re.compile(r".", re.I), "php", "language", 80),
    ("server", re.compile(r"\bapache\b", re.I), "apache", "server", 80),
    ("server", re.compile(r"\bnginx\b", re.I), "nginx", "server", 80),
    ("server", re.compile(r"microsoft-iis", re.I), "iis", "server", 90),
    ("server", re.compile(r"gunicorn|uvicorn|waitress", re.I), "python", "language", 85),
    ("server", re.compile(r"werkzeug", re.I), "flask", "framework", 90),
    ("server", re.compile(r"kestrel", re.I), "csharp", "language", 90),
    ("server", re.compile(r"tomcat", re.I), "java", "language", 90),
    ("server", re.compile(r"jetty", re.I), "java", "language", 90),
    ("server", re.compile(r"glassfish|payara", re.I), "java", "language", 90),
    ("server", re.compile(r"cloudflare", re.I), "cloudflare-waf", "waf", 80),
    ("server", re.compile(r"akamaighost", re.I), "akamai", "waf", 80),
    ("server", re.compile(r"incapsula", re.I), "imperva", "waf", 80),
    # --- NEW: cloud providers ---
    ("x-amz-cf-id", re.compile(r".", re.I), "aws", "cloud", 85),
    ("x-amz-request-id", re.compile(r".", re.I), "aws", "cloud", 70),
    ("x-amzn-requestid", re.compile(r".", re.I), "aws", "cloud", 75),
    ("x-amzn-trace-id", re.compile(r".", re.I), "aws", "cloud", 70),
    ("x-ms-request-id", re.compile(r".", re.I), "azure", "cloud", 80),
    ("x-azure-ref", re.compile(r".", re.I), "azure", "cloud", 85),
    ("x-goog-generation", re.compile(r".", re.I), "gcp", "cloud", 85),
    ("x-goog-stored-content-length", re.compile(r".", re.I), "gcp", "cloud", 70),
    ("x-served-by", re.compile(r"cache-", re.I), "fastly", "cloud", 60),
    ("x-vercel-id", re.compile(r".", re.I), "vercel", "cloud", 80),
    # --- Kubernetes / k8s ---
    ("server", re.compile(r"\bkubernetes\b|\bk8s\b", re.I),
        "kubernetes", "cloud", 90),
    # --- NEW: AI servers ---
    ("server", re.compile(r"ollama", re.I), "ollama", "ai", 85),
    ("server", re.compile(r"gradio", re.I), "gradio", "ai", 85),
    ("server", re.compile(r"vllm|text-generation-inference", re.I),
        "vllm", "ai", 85),
)

_GENERATOR_RE = re.compile(
    r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)',
    re.IGNORECASE,
)

_HTML_ASSET_SIGNATURES = (
    (re.compile(r"/wp-content/", re.I), "wordpress", "cms", 95),
    (re.compile(r"/wp-includes/", re.I), "wordpress", "cms", 95),
    (re.compile(r"/wp-json/", re.I), "wordpress", "cms", 90),
    (re.compile(r"/sites/default/files/", re.I), "drupal", "cms", 95),
    (re.compile(r"/sites/all/modules/", re.I), "drupal", "cms", 90),
    (re.compile(r"/media/jui/", re.I), "joomla", "cms", 90),
    (re.compile(r"/skin/frontend/", re.I), "magento", "cms", 95),
    (re.compile(r"/static/frontend/", re.I), "magento", "cms", 85),
    (re.compile(r"/_next/static/", re.I), "nextjs", "framework", 95),
    (re.compile(r"/__next", re.I), "nextjs", "framework", 85),
    (re.compile(r"/_nuxt/", re.I), "nuxt", "framework", 95),
    (re.compile(r"ng-version=", re.I), "angular", "framework", 90),
    (re.compile(r"data-reactroot", re.I), "react", "framework", 85),
    (re.compile(r"data-v-[0-9a-f]{8}", re.I), "vue", "framework", 85),
    (re.compile(r"/assets/application-[a-f0-9]+\.js", re.I), "rails", "framework", 90),
    (re.compile(r"/packs/js/", re.I), "rails", "framework", 85),
    (re.compile(r"/static/admin/", re.I), "django", "framework", 85),
    (re.compile(r"/static/rest_framework/", re.I), "django", "framework", 90),
    (re.compile(r"csrfmiddlewaretoken", re.I), "django", "framework", 85),
    (re.compile(r"__VIEWSTATE", re.I), "aspnet", "framework", 90),
    (re.compile(r"__EVENTVALIDATION", re.I), "aspnet", "framework", 90),
    (re.compile(r'javax\.faces|jsf\.js', re.I), "jsf", "framework", 90),
    (re.compile(r"grails", re.I), "grails", "framework", 80),
    # --- NEW: AI endpoints ---
    (re.compile(r"/gradio_api/", re.I), "gradio", "ai", 85),
    (re.compile(r"/api/predict", re.I), "gradio", "ai", 75),
    (re.compile(r"/static/studio/", re.I), "ollama", "ai", 85),
    (re.compile(r"/v1/chat/completions", re.I), "openai", "ai", 70),
    (re.compile(r"/api/generate", re.I), "ollama", "ai", 75),
    (re.compile(r"/api/tags", re.I), "ollama", "ai", 70),
    # --- Kubernetes / k8s ---
    (re.compile(r"kubernetes\.default\.svc|k8s\.io|\bkubernetes\b|\bk8s\b", re.I),
        "kubernetes", "cloud", 85),
)

_ERROR_PAGE_SIGNATURES = (
    (re.compile(r"You're seeing this error because you have <code>DEBUG\s*=\s*True</code>", re.I), "django", "framework", 95),
    (re.compile(r"Django Version:\s*\d", re.I), "django", "framework", 90),
    (re.compile(r"Exception Value:", re.I), "django", "framework", 80),
    (re.compile(r"Werkzeug Debugger", re.I), "flask", "framework", 95),
    (re.compile(r"Traceback\s*\(most recent call last\)", re.I), "python", "language", 70),
    (re.compile(r"Whoops!?\s*There was an error", re.I), "laravel", "framework", 95),
    (re.compile(r"Ignition", re.I), "laravel", "framework", 80),
    (re.compile(r"Symfony\\Component\\", re.I), "symfony", "framework", 85),
    (re.compile(r"<b>Fatal error</b>:", re.I), "php", "language", 85),
    (re.compile(r"<b>Parse error</b>:", re.I), "php", "language", 85),
    (re.compile(r"Undefined (index|variable|offset)", re.I), "php", "language", 75),
    (re.compile(r"\.php on line \d+", re.I), "php", "language", 80),
    (re.compile(r"ActionController::\w+", re.I), "rails", "framework", 90),
    (re.compile(r"ActiveRecord::\w+", re.I), "rails", "framework", 90),
    (re.compile(r"Rails\.root:", re.I), "rails", "framework", 90),
    (re.compile(r"<h1>Routing Error</h1>", re.I), "rails", "framework", 90),
    (re.compile(r"Server Error in ['\"]?/['\"]? Application", re.I), "aspnet", "framework", 95),
    (re.compile(r"<title>.*Runtime Error</title>", re.I), "aspnet", "framework", 85),
    (re.compile(r"ASP\.NET is configured to show", re.I), "aspnet", "framework", 85),
    (re.compile(r"Whitelabel Error Page", re.I), "spring", "framework", 95),
    (re.compile(r"org\.springframework\.", re.I), "spring", "framework", 85),
    (re.compile(r"Cannot\s+(GET|POST|PUT|DELETE)\s+/", re.I), "express", "framework", 80),
    # --- NEW: AI servers ---
    (re.compile(r'\{"error":\s*"model not found"', re.I), "ollama", "ai", 85),
    (re.compile(r'"object":\s*"error".*"code":\s*"invalid_request"', re.I),
        "openai", "ai", 80),
    (re.compile(r"\bGradio\b.*\bTraceback\b", re.I), "gradio", "ai", 75),
)


# =====================================================================
# Fingerprint functions
# =====================================================================
def _fingerprint_headers(headers: Dict[str, str], stack: TechStack) -> None:
    for hdr, pattern, name, kind, conf in _HEADER_SIGNATURES:
        value = headers.get(hdr)
        if not value or not pattern.search(value):
            continue
        if kind == "waf":
            stack.waf = name
        elif kind == "server":
            if name not in stack.servers:
                stack.servers.append(name)
        elif kind == "language":
            stack.add_language(name, conf, f"{hdr}: {value}")
        elif kind == "framework":
            stack.add_framework(name, conf, f"{hdr}: {value}")
        elif kind == "cloud":
            stack.add_cloud(name, conf, f"{hdr}: {value}")
        elif kind == "ai":
            stack.add_ai(name, conf, f"{hdr}: {value}")
        elif kind in ("cms", "static_site"):
            if stack.cms is None:
                stack.cms = name

    # Kubernetes API servers and ingresses emit x-kubernetes-* (or
    # x-k8s-*) headers. Detect from the header NAME, not just the value.
    for hdr, value in headers.items():
        hdr_name = str(hdr).lower()
        if (
            hdr_name.startswith("x-kubernetes-")
            or hdr_name.startswith("x-k8s-")
            or "kubernetes" in hdr_name
        ):
            stack.add_cloud("kubernetes", 90, f"{hdr}: {value}")
            break


def _fingerprint_cookies(cookies: Iterable[Dict[str, Any]], stack: TechStack) -> None:
    names = {(c.get("name") or "").lower() for c in (cookies or []) if c.get("name")}
    for pattern, name, kind, conf in _COOKIE_SIGNATURES:
        if not any(pattern.search(n) for n in names):
            continue
        if kind == "waf":
            stack.waf = stack.waf or name
        elif kind == "language":
            stack.add_language(name, conf, f"cookie:{name}")
        elif kind == "framework":
            stack.add_framework(name, conf, f"cookie:{name}")
        elif kind == "cloud":
            stack.add_cloud(name, conf, f"cookie:{name}")
        elif kind == "ai":
            stack.add_ai(name, conf, f"cookie:{name}")
        elif kind == "cms":
            stack.cms = stack.cms or name


def _fingerprint_html(html: str, stack: TechStack) -> None:
    if not html:
        return
    m = _GENERATOR_RE.search(html)
    if m:
        gen = m.group(1).lower()
        if "wordpress" in gen:
            stack.cms = stack.cms or "wordpress"
            stack.add_language("php", 90, "meta generator")
        elif "drupal" in gen:
            stack.cms = stack.cms or "drupal"
            stack.add_language("php", 90, "meta generator")
        elif "joomla" in gen:
            stack.cms = stack.cms or "joomla"
            stack.add_language("php", 90, "meta generator")
        elif "ghost" in gen:
            stack.cms = stack.cms or "ghost"
            stack.add_language("node", 90, "meta generator")
        elif "hugo" in gen:
            stack.add_framework("hugo", 90, "meta generator")

    for pattern, name, kind, conf in _HTML_ASSET_SIGNATURES:
        if not pattern.search(html):
            continue
        if kind == "cms" and stack.cms is None:
            stack.cms = name
        elif kind == "language":
            stack.add_language(name, conf, f"html: {pattern.pattern}")
        elif kind == "framework":
            stack.add_framework(name, conf, f"html: {pattern.pattern}")
        elif kind == "cloud":
            stack.add_cloud(name, conf, f"html: {pattern.pattern}")
        elif kind == "ai":
            stack.add_ai(name, conf, f"html: {pattern.pattern}")


def _fingerprint_assets(urls: Iterable[str], stack: TechStack) -> None:
    joined = " ".join(str(u) for u in (urls or []))
    if not joined:
        return
    for pattern, name, kind, conf in _HTML_ASSET_SIGNATURES:
        if not pattern.search(joined):
            continue
        if kind == "cms" and stack.cms is None:
            stack.cms = name
        elif kind == "language":
            stack.add_language(name, conf, f"asset: {pattern.pattern}")
        elif kind == "framework":
            stack.add_framework(name, conf, f"asset: {pattern.pattern}")
        elif kind == "cloud":
            stack.add_cloud(name, conf, f"asset: {pattern.pattern}")
        elif kind == "ai":
            stack.add_ai(name, conf, f"asset: {pattern.pattern}")


async def _fingerprint_js_runtime(page, stack: TechStack) -> None:
    try:
        js_result = await page.evaluate("""() => {
            const out = {};
            if (window.React || window.ReactDOM) out.react = true;
            if (window.__VUE__ || window.Vue) out.vue = true;
            if (window.angular) out.angular = true;
            if (window.__NEXT_DATA__) out.nextjs = true;
            if (window.__NUXT__) out.nuxt = true;
            if (window.jQuery) out.jquery = true;
            if (window.Shopify) out.shopify = true;
            if (window.wp) out.wordpress = true;
            if (window.Ember) out.ember = true;
            if (window.gradio_config) out.gradio = true;
            if (window.ollama_config) out.ollama = true;
            return out;
        }""")
        if js_result.get("react"):
            stack.add_framework("react", 95, "window.React object")
        if js_result.get("vue"):
            stack.add_framework("vue", 95, "window.Vue object")
        if js_result.get("angular"):
            stack.add_framework("angular", 95, "window.angular object")
        if js_result.get("nextjs"):
            stack.add_framework("nextjs", 95, "window.__NEXT_DATA__")
        if js_result.get("nuxt"):
            stack.add_framework("nuxt", 95, "window.__NUXT__")
        if js_result.get("shopify"):
            stack.cms = "shopify"
        if js_result.get("wordpress"):
            stack.cms = "wordpress"
        if js_result.get("gradio"):
            stack.add_ai("gradio", 95, "window.gradio_config")
        if js_result.get("ollama"):
            stack.add_ai("ollama", 95, "window.ollama_config")
    except Exception as e:
        logger.debug("JS runtime fingerprint failed: %s", e)


async def _fingerprint_error_pages(
    bm, target_url: str, stack: TechStack, timeout_ms: int
) -> None:
    try:
        parsed = urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return
    probes = [
        f"/fusen-probe-{secrets.token_hex(4)}.php",
        f"/fusen-probe-{secrets.token_hex(4)}.aspx",
        f"/fusen-probe-{secrets.token_hex(4)}.jsp",
        f"/fusen-probe-{secrets.token_hex(4)}",
    ]
    for path in probes:
        try:
            resp = await bm.context.request.get(
                origin + path, timeout=min(timeout_ms, 5000), max_redirects=0,
            )
            body = await resp.text()
            if not body:
                continue
            head = body[:8000]
            for pattern, name, kind, conf in _ERROR_PAGE_SIGNATURES:
                if pattern.search(head):
                    if kind == "language":
                        stack.add_language(name, conf, f"error page: {path}")
                    elif kind == "framework":
                        stack.add_framework(name, conf, f"error page: {path}")
                    elif kind == "cloud":
                        stack.add_cloud(name, conf, f"error page: {path}")
                    elif kind == "ai":
                        stack.add_ai(name, conf, f"error page: {path}")
                    break
        except Exception:
            continue


# =====================================================================
# Wappalyzer second pass
# =====================================================================
class WappalyzerBackend:
    def __init__(self) -> None:
        self._wappalyzer = None
        self._available = self._try_init()

    def _try_init(self) -> bool:
        try:
            from Wappalyzer import Wappalyzer
        except ImportError:
            logger.info(
                "wappalyzer-python3 not installed; using built-in "
                "fingerprints only (~125 vs ~1400). "
                "Install with: pip install wappalyzer-python3"
            )
            return False
        try:
            self._wappalyzer = Wappalyzer.latest()
            logger.info(
                "Wappalyzer DB loaded (%d technologies)",
                len(self._wappalyzer.technologies),
            )
            return True
        except Exception as e:
            logger.warning("Wappalyzer init failed: %s", e)
            return False

    def is_available(self) -> bool:
        return self._available

    def detect(
        self,
        url: str,
        html: str,
        headers: Dict[str, str],
        cookies: list,
    ) -> Dict[str, Dict[str, Any]]:
        if not self._available or not html:
            return {}
        try:
            from Wappalyzer import WebPage
        except ImportError:
            return {}

        try:
            webpage = WebPage(
                url=url,
                html=html,
                headers=dict(headers or {}),
                cookies=list(cookies or []),
            )
        except (TypeError, AttributeError):
            try:
                webpage = WebPage(url, html, dict(headers or {}))
            except Exception as e:
                logger.debug(
                    "Wappalyzer WebPage construct failed: %s", e
                )
                return {}

        try:
            return self._wappalyzer.analyze_with_versions_and_categories(webpage)
        except AttributeError:
            try:
                return self._wappalyzer.analyze_with_versions(webpage)
            except AttributeError:
                try:
                    return self._wappalyzer.analyze(webpage)
                except Exception as e:
                    logger.debug("Wappalyzer analyze failed: %s", e)
                    return {}
        except Exception as e:
            logger.debug("Wappalyzer analyze failed: %s", e)
            return {}


_wappalyzer_singleton: Optional[WappalyzerBackend] = None


def _get_wappalyzer() -> WappalyzerBackend:
    global _wappalyzer_singleton
    if _wappalyzer_singleton is None:
        _wappalyzer_singleton = WappalyzerBackend()
    return _wappalyzer_singleton


# =====================================================================
# Wappalyzer -> TechStack
# =====================================================================
_CLOUD_HINTS = ("cloud", "paas", "iaas", "cdn")
_AI_HINTS = ("ai", "machine learning", "llm", "neural")


def _wappalyzer_to_techstack(results: Dict[str, Dict[str, Any]]) -> TechStack:
    ts = TechStack()
    for tech_name, info in results.items():
        categories = [str(c).lower() for c in (info.get("categories") or [])]
        versions = info.get("versions") or []
        version_str = f" v{versions[0]}" if versions else ""
        confidence = 80
        reason = f"wappalyzer:{tech_name}{version_str}"

        if any("language" in c for c in categories):
            ts.add_language(tech_name.lower(), confidence, reason)
        if any("framework" in c or "web framework" in c for c in categories):
            ts.add_framework(tech_name.lower(), confidence, reason)
        if any("cms" in c or "content management" in c for c in categories):
            if not ts.cms:
                ts.cms = tech_name.lower()
        if any("server" in c for c in categories):
            if tech_name.lower() not in ts.servers:
                ts.servers.append(tech_name.lower())
        if any("waf" in c or "security" in c for c in categories):
            if not ts.waf:
                ts.waf = tech_name.lower()

        # Cloud / AI detection via category keywords
        if any(any(h in c for h in _CLOUD_HINTS) for c in categories):
            if not ts.cloud_provider:
                ts.cloud_provider = tech_name.lower()
        if any(any(h in c for h in _AI_HINTS) for c in categories):
            ts.ai_frameworks[tech_name.lower()] = confidence

        ts.wappalyzer[tech_name] = {
            "categories": list(categories),
            "versions": list(versions),
        }

    return ts


def _merge_tech_stacks(base: TechStack, extra: TechStack) -> None:
    for lang, conf in extra.languages.items():
        if conf > base.languages.get(lang, 0):
            base.languages[lang] = conf
    for fw, conf in extra.frameworks.items():
        if conf > base.frameworks.get(fw, 0):
            base.frameworks[fw] = conf
    if not base.cms and extra.cms:
        base.cms = extra.cms
    for srv in extra.servers:
        if srv not in base.servers:
            base.servers.append(srv)
    if not base.waf and extra.waf:
        base.waf = extra.waf
    if not base.cloud_provider and extra.cloud_provider:
        base.cloud_provider = extra.cloud_provider
    for ai_name, conf in extra.ai_frameworks.items():
        if conf > base.ai_frameworks.get(ai_name, 0):
            base.ai_frameworks[ai_name] = conf
    base.evidence.extend(extra.evidence)
    for name, info in extra.wappalyzer.items():
        if name not in base.wappalyzer:
            base.wappalyzer[name] = info


# =====================================================================
# Public entry point
# =====================================================================
async def detect_tech_stack(
    bm, target_url: str, timeout_ms: int = 10000,
    config=None,
) -> TechStack:
    """Fingerprint the target stack. Never raises."""
    stack = TechStack()
    headers: Dict[str, str] = {}
    cookies: list = []
    html = ""

    response = None
    try:
        response = await bm.page.goto(
            target_url, wait_until="domcontentloaded", timeout=timeout_ms,
        )
    except Exception as e:
        logger.debug("Tech detection navigation failed: %s", e)
        return stack
    stack.probed = True

    if response is not None:
        try:
            headers = {
                k.lower(): v
                for k, v in (await response.all_headers()).items()
            }
        except Exception:
            headers = {}
    _fingerprint_headers(headers, stack)

    try:
        cookies = await bm.context.cookies()
    except Exception:
        cookies = []
    _fingerprint_cookies(cookies, stack)

    try:
        html = await bm.page.content()
    except Exception:
        html = ""
    _fingerprint_html(html, stack)

    scripts = getattr(bm.page, "_dast_scripts", []) or []
    _fingerprint_assets(scripts, stack)

    await _fingerprint_js_runtime(bm.page, stack)

    await _fingerprint_error_pages(bm, target_url, stack, timeout_ms)

    enable_wapp = (
        getattr(config, "enable_wappalyzer", True) if config else True
    )
    if enable_wapp and html:
        try:
            wapp = _get_wappalyzer()
            if wapp.is_available():
                wapp_results = wapp.detect(
                    url=target_url, html=html,
                    headers=headers, cookies=cookies,
                )
                if wapp_results:
                    wapp_ts = _wappalyzer_to_techstack(wapp_results)
                    _merge_tech_stacks(stack, wapp_ts)
                    logger.info(
                        "Wappalyzer: %d technologies detected",
                        len(wapp_results),
                    )
        except Exception as e:
            logger.warning("Wappalyzer pass failed: %s", e)

    logger.info("Tech stack detected: %s", stack.summary())
    return stack