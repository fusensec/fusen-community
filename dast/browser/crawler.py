"""BFS crawler for the DAST scanner."""
from __future__ import annotations

import asyncio
import heapq
import logging
import os
import re
import time
from itertools import count as _iter_count
from typing import AsyncIterator, Dict, List, Set, Tuple
from urllib.parse import (
    urljoin, urlparse, urlunparse, urlencode, parse_qsl,
)

from core.models import CrawlPage

logger = logging.getLogger(__name__)


_DROP_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "jsessionid", "phpsessid", "sid", "sessionid", "session_id",
    "_ga", "_gl", "fbclid", "gclid",
}


_ERROR_TITLE_RE = re.compile(
    r"\b(404|not\s*found|page\s+not\s+found|error\s+\d{3}|"
    r"access\s+denied|forbidden|unauthorized|"
    r"internal\s+server\s+error)\b",
    re.IGNORECASE,
)


def _looks_like_error_page(title: str, status: int) -> bool:
    if status >= 400:
        return True
    if not title:
        return False
    return bool(_ERROR_TITLE_RE.search(title))


def normalize_url(url: str) -> str:
    try:
        p = urlparse(url)
        query = [
            (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
            if k.lower() not in _DROP_PARAMS
        ]
        query.sort(key=lambda kv: kv[0])
        path = p.path
        # Do NOT strip a trailing slash from directory-style paths. Many
        # apps 301 `/dir` -> `/dir/`, and behind a reverse proxy that
        # redirect can drop the port or change the origin, making the
        # crawler reject the redirected page as off-scope (observed on
        # DVWA: `https://host:4280/vulnerabilities/sqli` redirected to
        # `https://host/` with the port lost). Keeping the slash sends
        # the canonical URL directly and avoids the redirect entirely.
        return urlunparse((
            p.scheme, p.netloc, path, p.params, urlencode(query), "",
        ))
    except Exception:
        return url


def template_key(url: str) -> str:
    try:
        p = urlparse(url)
        names = ",".join(sorted(k for k, _ in parse_qsl(p.query)))
        return f"{p.netloc}{p.path}?{names}"
    except Exception:
        return url


def dedup_key_for_url(url: str) -> str:
    """Return a normalized key for finding deduplication."""
    try:
        p = urlparse(url)
        clean = []
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            lower = v.lower()
            if (
                "XSS_" in v
                or "<script" in lower
                or "%3cscript" in lower
                or "alert(" in lower
                or "alert%28" in lower
                or "onerror=" in lower
                or "onload=" in lower
                or "javascript:" in lower
            ):
                continue
            clean.append((k, v))

        path = p.path
        for suffix in (".jsp", ".html", ".htm", ".php", ".asp", ".aspx"):
            if path.endswith("/index" + suffix):
                path = path[: -len("/index" + suffix)] + "/"
                break

        segments = path.split("/")
        normalized: List[str] = []
        for seg in segments:
            if seg.isdigit():
                normalized.append("{id}")
            else:
                normalized.append(seg)
        path = "/".join(normalized)

        if len(path) > 1:
            path = path.rstrip("/")

        return urlunparse((
            p.scheme, p.netloc, path, "", urlencode(clean), "",
        ))
    except Exception:
        return url


_LOGOUT_TOKENS = (
    "logout", "log-out", "signout", "sign-out", "logoff", "log-off",
)


def is_logout_url(url: str) -> bool:
    try:
        path = (urlparse(url).path or "").lower()
    except Exception:
        return False
    return any(tok in path for tok in _LOGOUT_TOKENS)


def build_auth_seeds(landing_url, target_url, success_contains=""):
    """Ordered crawl seeds for an authenticated scan.

    Post-login landing first, then the configured success URL (if it
    looks like a path/URL), then the target. Same-host only, no
    logout/login pages, deduplicated.
    """
    seeds = []
    target_host = urlparse(target_url).hostname if target_url else None

    def _add(u):
        if not u or not isinstance(u, str):
            return
        full = urljoin(target_url, u) if target_url else u
        if target_host and urlparse(full).hostname != target_host:
            return
        if is_logout_url(full):
            return
        norm = normalize_url(full)
        if norm not in seeds:
            seeds.append(norm)

    _add(landing_url)
    if success_contains and ("/" in success_contains):
        _add(success_contains)
    _add(target_url)
    return seeds


def auth_area_prefix(landing_url):
    """Directory prefix of the post-login landing page, e.g. /bank/."""
    try:
        path = urlparse(landing_url or "").path or ""
    except Exception:
        return ""
    if "/" not in path:
        return ""
    prefix = path.rsplit("/", 1)[0] + "/"
    return prefix if len(prefix) > 1 else ""


def _effective_port(url: str) -> int:
    p = urlparse(url)
    if p.port:
        return p.port
    return 443 if p.scheme == "https" else 80


def is_same_host(
    url: str, target_host: str, target_port: int | None = None,
) -> bool:
    try:
        p = urlparse(url)
        if p.hostname != target_host:
            return False
        if target_port is None:
            return True
        return _effective_port(url) == target_port
    except Exception:
        return False


# ---------------------------------------------------------------------
# Page importance scoring
# ---------------------------------------------------------------------
# These are generic, target-independent heuristics: they rank URLs by how
# likely they are to expose an attack surface, so a capped crawl (quick:
# 15 pages, normal: 100 pages) spends its budget on the pages that matter.
_PRIORITY_HIGH_TOKENS = (
    "login", "signin", "sign-in", "auth", "admin", "administrator",
    "dashboard", "account", "profile", "manage", "cpanel", "controlpanel",
    "api", "rest", "graphql", "swagger", "openapi", "soap", "wsdl",
    "upload", "download", "search", "query", "redirect", "callback",
    "password", "passwd", "reset", "forgot", "payment", "checkout",
    "cart", "order", "invoice", "config", "backup", "debug",
    "phpinfo", "sql", "shell", "exec", "cmd",
)
_PRIORITY_MED_TOKENS = (
    "edit", "update", "delete", "add", "new", "create", "register",
    "comment", "message", "feedback", "report", "export", "view",
)
_STATIC_EXTENSIONS = {
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".tar", ".gz",
    ".mp4", ".mp3", ".map", ".txt",
}
_SERVER_EXTENSIONS = {
    ".php", ".jsp", ".asp", ".aspx", ".do", ".action", ".cgi", ".py",
    ".rb", ".xml", ".json", ".asmx", ".svc",
}
_ATTACK_PARAM_NAMES = {
    "id", "uid", "user", "userid", "file", "filename", "path", "page",
    "url", "redirect", "q", "query", "search", "term", "cmd", "exec",
    "cat", "action", "do", "view", "doc", "name", "email", "token",
    "key", "ref", "tab", "target", "dest",
}


def page_priority(url: str, depth: int) -> int:
    """Higher means more important. Pure function, no network I/O.

    Used to order the crawl frontier so a page-capped scan visits the
    highest-value URLs first. The score is URL-only because metadata
    (status, title, form count) is only available after navigation.
    """
    try:
        parts = urlparse(url)
    except Exception:
        return 0
    path = (parts.path or "").lower()
    query = parts.query or ""
    score = 100 - (depth * 5)

    ext = os.path.splitext(path)[1].lower()
    if ext in _STATIC_EXTENSIONS:
        score -= 200
    elif ext in _SERVER_EXTENSIONS:
        score += 25

    if any(tok in path for tok in _PRIORITY_HIGH_TOKENS):
        score += 20
    elif any(tok in path for tok in _PRIORITY_MED_TOKENS):
        score += 10

    if query:
        score += 15
        try:
            names = {
                k.lower() for k, _ in parse_qsl(query, keep_blank_values=True)
            }
            score += 5 * len(names & _ATTACK_PARAM_NAMES)
        except Exception:
            pass

    if path in ("", "/") or path.endswith("/index.php") \
            or path.endswith("/index.jsp") or path.endswith("/default.aspx"):
        score += 5
    return score


# ---------------------------------------------------------------------
# Phase 2b — form submit JS
# ---------------------------------------------------------------------
_SUBMIT_FIRST_SAFE_FORM_JS = """
((seenSignatures) => {
    const forms = Array.from(document.querySelectorAll('form'));
    if (!forms.length) return null;

    const destructiveActionTokens = [
        '/delete', '/remove', '/destroy', '/cancel',
        '/logout', '/signout', '/sign-out', '/unsubscribe',
        '/deactivate', '/close', '/terminate', '/revoke',
    ];
    const destructiveButtonTexts = [
        'delete', 'remove', 'destroy', 'cancel', 'logout',
        'sign out', 'unsubscribe', 'deactivate', 'close',
        'terminate', 'revoke', 'reset',
    ];
    const searchInputNames = new Set([
        'q', 'query', 'search', 's', 'keyword', 'term',
    ]);

    const isSearchBox = (form) => {
        const action = (form.getAttribute('action') || '').trim();
        const method = (
            form.getAttribute('method') || 'GET'
        ).toUpperCase();
        const inputs = form.querySelectorAll(
            'input:not([type="hidden"]):not([type="submit"]):not([type="button"]), textarea'
        );
        if (method === 'POST') return false;
        if (action) return false;
        if (form.querySelector('textarea')) return false;
        if (form.querySelector('input[type="email"]')) return false;
        if (inputs.length !== 1) return false;
        const inp = inputs[0];
        const type = (inp.getAttribute('type') || 'text').toLowerCase();
        const name = (inp.getAttribute('name') || '').toLowerCase();
        return type === 'search' || searchInputNames.has(name);
    };

    const candidates = [];

    for (const form of forms) {
        const action = (form.getAttribute('action') || '').toLowerCase();
        const method = (form.getAttribute('method') || 'GET').toUpperCase();

        if (method === 'DELETE') continue;
        if (destructiveActionTokens.some(t => action.includes(t))) continue;
        if (isSearchBox(form)) continue;

        let submitBtn = form.querySelector(
            'button[type="submit"], input[type="submit"]'
        );
        if (!submitBtn) {
            submitBtn = form.querySelector('button:not([type])');
        }
        if (!submitBtn) continue;

        const buttonText = (
            submitBtn.textContent ||
            submitBtn.value ||
            submitBtn.getAttribute('aria-label') ||
            ''
        ).toLowerCase().trim();
        if (destructiveButtonTexts.some(t => buttonText.includes(t))) {
            continue;
        }

        const inputNames = Array.from(
            form.querySelectorAll('input, textarea, select')
        ).map(i => (i.getAttribute('name') || i.id || '')
            .toLowerCase()).sort().join(',');
        const signature = method + '|' + action + '|' +
            buttonText + '|' + inputNames;
        if ((seenSignatures || []).includes(signature)) continue;

        const fillable = form.querySelectorAll(
            'input[type="text"], input[type="email"], ' +
            'input[type="url"], input[type="tel"], ' +
            'input[type="number"], input:not([type]), textarea'
        );

        let score = 0;
        if (method === 'POST') score += 4;
        if (action) score += 2;
        if (form.querySelector('textarea')) score += 3;
        if (form.querySelector('input[type="email"]')) score += 2;
        score += Math.min(fillable.length, 3);

        candidates.push({ form, submitBtn, buttonText, method, score, signature });
    }

    if (!candidates.length) return null;

    candidates.sort((a, b) => b.score - a.score);

    const pickBenign = (input) => {
        const type = (input.getAttribute('type') || 'text').toLowerCase();
        const name = (input.getAttribute('name') || '').toLowerCase();
        if (type === 'email' || name.includes('email')) {
            return 'scanner@example.com';
        }
        if (type === 'tel' || name.includes('phone')) {
            return '5555555555';
        }
        if (type === 'number') return '1';
        if (type === 'url') return 'https://example.com/';
        if (name.includes('name')) return 'Scanner Test';
        if (name.includes('subject')) return 'Scanner Test';
        return 'scanner-test';
    };

    for (const cand of candidates) {
        const { form, submitBtn, method, signature } = cand;

        const fillableSelector = [
            'input[type="text"]',
            'input[type="email"]',
            'input[type="url"]',
            'input[type="tel"]',
            'input[type="number"]',
            'input:not([type])',
            'textarea',
        ].join(',');
        const inputs = form.querySelectorAll(fillableSelector);
        for (const input of inputs) {
            if (input.disabled) continue;
            if (input.value && input.value.length > 0) continue;
            try {
                input.value = pickBenign(input);
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.dispatchEvent(new Event('change', { bubbles: true }));
            } catch (_) {}
        }

        for (const sel of form.querySelectorAll('select[required]')) {
            if (sel.selectedIndex >= 0 && sel.value) continue;
            for (const opt of sel.options) {
                if (opt.value) {
                    sel.selectedIndex = opt.index;
                    break;
                }
            }
        }

        if (form.querySelector('input[type="file"][required]')) continue;

        try {
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(submitBtn);
            } else {
                submitBtn.click();
            }
        } catch (_) {
            continue;
        }

        return {
            action: form.getAttribute('action') || '',
            method: method,
            buttonText: cand.buttonText.slice(0, 40),
            score: cand.score,
            signature: signature,
        };
    }

    return null;
});
"""


# ---------------------------------------------------------------------
# Phase 2d — intent-labelled button click JS
# ---------------------------------------------------------------------
_CLICK_INTENT_BUTTON_JS = """
(() => {
    const inAnyForm = (el) => {
        let p = el;
        while (p) {
            if (p.tagName === 'FORM') return true;
            p = p.parentElement;
        }
        return false;
    };

    const inNavContext = (el) => {
        let p = el;
        let depth = 0;
        while (p && p !== document.body && depth < 12) {
            const tag = (p.tagName || '').toUpperCase();
            if (tag === 'NAV' || tag === 'HEADER' || tag === 'FOOTER') {
                return true;
            }
            const id = (p.id || '').toLowerCase();
            const cls = (p.className || '').toString().toLowerCase();
            const role = (
                (p.getAttribute && p.getAttribute('role')) || ''
            ).toLowerCase();
            const blob = id + ' ' + cls;
            if (/(\\bnav|navbar|menu|menubar|footer|header|breadcrumb|sidebar\\b)/.test(blob)) {
                return true;
            }
            if (role === 'navigation' || role === 'menubar' || role === 'menu' || role === 'tablist') {
                return true;
            }
            p = p.parentElement;
            depth += 1;
        }
        return false;
    };

    const isVisible = (el) => {
        try {
            const style = window.getComputedStyle(el);
            if (style.display === 'none') return false;
            if (style.visibility === 'hidden') return false;
            if (parseFloat(style.opacity || '1') < 0.1) return false;
            const r = el.getBoundingClientRect();
            if (r.width < 2 || r.height < 2) return false;
            return true;
        } catch (_) { return false; }
    };

    const isDisabled = (el) => {
        try {
            if (el.disabled) return true;
            if (el.getAttribute('aria-disabled') === 'true') return true;
            if (el.hasAttribute('hidden')) return true;
        } catch (_) {}
        return false;
    };

    const destructiveTokens = [
        'delete', 'remove', 'destroy', 'cancel', 'logout', 'sign out',
        'signout', 'unsubscribe', 'deactivate', 'close', 'terminate',
        'revoke', 'reset', 'clear', 'discard', 'drop', 'unlink',
        'deactivate', 'disable',
    ];

    const actionScores = [
        [/(\\bsend\\b|\\bsubmit\\b|\\bcontact\\b|reach out|get in touch|talk to us|\\brequest\\b|\\benquire\\b|\\binquire\\b|\\bmessage\\b)/i, 10],
        [/(\\bsave\\b|\\bupdate\\b|\\bapply\\b|\\bconfirm\\b|\\bcontinue\\b|\\bproceed\\b|\\bregister\\b|\\bcreate\\b|\\badd\\b|\\bpost\\b|\\bsign up\\b)/i, 5],
        [/(\\btry\\b|\\bstart\\b|\\bbegin\\b|get started|learn more|read more|\\bexplore\\b|see more|\\bview\\b)/i, 2],
    ];

    const scoreText = (text) => {
        let score = 0;
        for (const [re, pts] of actionScores) {
            if (re.test(text)) score += pts;
        }
        return score;
    };

    const detachedFillables = document.querySelectorAll(
        'input[type="text"], input[type="email"], ' +
        'input[type="url"], input[type="tel"], textarea'
    );
    for (const inp of detachedFillables) {
        if (inAnyForm(inp)) continue;
        if (inp.disabled) continue;
        if (inp.value && inp.value.length > 0) continue;
        if (!isVisible(inp)) continue;
        try {
            const type = (
                inp.getAttribute('type') || 'text'
            ).toLowerCase();
            const name = (
                inp.getAttribute('name') || ''
            ).toLowerCase();
            let v = 'scanner-test';
            if (type === 'email' || name.includes('email')) {
                v = 'scanner@example.com';
            } else if (name.includes('subject')) {
                v = 'Scanner Test';
            }
            inp.value = v;
            inp.dispatchEvent(new Event('input', { bubbles: true }));
            inp.dispatchEvent(new Event('change', { bubbles: true }));
        } catch (_) {}
    }

    const selectors = [
        'button',
        'input[type="button"]',
        'input[type="submit"]',
        '[role="button"]',
    ];
    const seen = new Set();
    const candidates = [];

    for (const sel of selectors) {
        for (const el of document.querySelectorAll(sel)) {
            if (seen.has(el)) continue;
            seen.add(el);

            if (inAnyForm(el)) continue;
            if (inNavContext(el)) continue;
            if (!isVisible(el)) continue;
            if (isDisabled(el)) continue;

            if (el.tagName === 'A') {
                const href = el.getAttribute('href') || '';
                if (/^(mailto:|tel:|javascript:)/i.test(href)) continue;
            }

            let text = (
                el.textContent ||
                el.value ||
                el.getAttribute('aria-label') ||
                el.getAttribute('title') ||
                ''
            ).trim().toLowerCase();

            if (!text) continue;
            if (text.length > 80) text = text.slice(0, 80);
            if (destructiveTokens.some(t => text.includes(t))) continue;

            const score = scoreText(text);
            if (score <= 0) continue;

            candidates.push({
                el,
                text: text.slice(0, 40),
                score,
            });
        }
    }

    if (!candidates.length) return null;

    const byText = new Map();
    for (const c of candidates) {
        const existing = byText.get(c.text);
        if (!existing || existing.score < c.score) {
            byText.set(c.text, c);
        }
    }
    const final = Array.from(byText.values())
        .sort((a, b) => b.score - a.score);
    const pick = final[0];

    try {
        pick.el.scrollIntoView({ block: 'center', behavior: 'instant' });
    } catch (_) {}

    try {
        const evt = new MouseEvent('click', {
            bubbles: true,
            cancelable: true,
            view: window,
        });
        pick.el.dispatchEvent(evt);
    } catch (_) {
        try { pick.el.click(); } catch (_) { return null; }
    }

    return {
        text: pick.text,
        score: pick.score,
    };
})();
"""


class Crawler:
    """Breadth-first crawler over a single target host + port."""

    def __init__(self, browser_manager, config) -> None:
        self.bm = browser_manager
        self.config = config
        self.truncated = False
        self.warnings: list = []  # timeout-warnings

        # --- Live counters ----------------------------------------
        self.visited_count: int = 0
        # Normalized URLs actually fetched, kept for downstream stages
        # such as hidden-parameter discovery.
        self.visited_urls: List[str] = []
        self.queued: int = 0
        self.discovered: int = 0
        self.login_pages_seen: int = 0

        # --- Captured requests ------------------------------------
        self.captured_xhr: List[Dict[str, object]] = []

        # --- Active interaction counters --------------------------
        self.forms_submitted: int = 0
        self._submitted_forms = set()
        self.authenticated: bool = False
        self.auth_pages_visited: int = 0
        self.warnings = []
        self._auth_prefix: str = ""
        self.buttons_clicked: int = 0

    # ----------------------------------------------------------------
    async def _discover_hidden_urls(
        self, start_url: str, target_host: str, target_port: int | None
    ) -> List[str]:
        """Discover URLs via robots.txt, sitemap.xml, and path enumeration."""
        discovered: List[str] = []
        parsed = urlparse(start_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # 1. Robots.txt parsing
        try:
            resp = await self.bm.context.request.get(f"{origin}/robots.txt", timeout=5000)
            if resp.status == 200:
                text = await resp.text()
                for line in text.splitlines():
                    if line.lower().startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/" and "*" not in path:
                            discovered.append(urljoin(origin, path))
        except Exception:
            pass

        # 2. Sitemap.xml parsing
        try:
            resp = await self.bm.context.request.get(f"{origin}/sitemap.xml", timeout=5000)
            if resp.status == 200:
                text = await resp.text()
                import re
                for m in re.finditer(r"<loc>(.*?)</loc>", text):
                    discovered.append(m.group(1).strip())
        except Exception:
            pass

        # 3. Basic Path Enumeration (Common API & Admin paths)
        common_paths = [
            "/admin", "/api", "/api/v1", "/api/v2", "/login", "/dashboard",
            "/swagger.json", "/openapi.json", "/graphql", "/health", "/metrics",
            "/.well-known/security.txt", "/config", "/backup", "/console"
        ]
        for p in common_paths:
            discovered.append(urljoin(origin, p))

        # 4. Opt-in curated path enumeration. Reuses the same curated list
        #    the DefaultPagesCheck uses, so there is no extra data file.
        #    Off by default — it can add 100+ URLs to the crawl queue.
        if bool(getattr(self.config, "hidden_path_enum", False)):
            try:
                import yaml
                from pathlib import Path as _Path
                path_file = (
                    _Path(__file__).resolve().parents[1]
                    / "data" / "default_pages.yaml"
                )
                if path_file.exists():
                    spec = yaml.safe_load(
                        path_file.read_text(encoding="utf-8")
                    ) or {}
                    # The curated file is a top-level YAML list; tolerate a
                    # dict with a `paths:` key as well.
                    entries = (
                        spec if isinstance(spec, list)
                        else (spec.get("paths", []) or [])
                    )
                    cap = int(getattr(self.config, "hidden_path_max", 100))
                    for entry in entries[:cap]:
                        rel = entry.get("path") if isinstance(entry, dict) else entry
                        if not rel or not isinstance(rel, str):
                            continue
                        if rel.startswith("http"):
                            continue
                        discovered.append(urljoin(origin, rel.lstrip("/")))
                    logger.info(
                        "Hidden-path enumeration enabled: added up to %d "
                        "curated paths", cap,
                    )
            except Exception as e:
                logger.debug("Hidden-path enumeration failed: %s", e)

        # Filter to ensure they are on the same host
        valid = [
            u for u in discovered 
            if is_same_host(u, target_host, target_port)
        ]
        logger.info("Umbrella discovery found %d new seeds (robots, sitemap, enum)", len(valid))
        return valid

    # ----------------------------------------------------------------
    async def _drain_xhr(
        self, page, current_url: str,
        target_host: str, target_port: int | None,
    ) -> int:
        """Drain ``window.__dast_xhr`` into ``self.captured_xhr``."""
        try:
            raw = await page.evaluate(
                "window.__dast_xhr_drain ? window.__dast_xhr_drain() : []"
            )
        except Exception as e:
            logger.debug("XHR drain failed: %s", e)
            return 0

        if not raw:
            return 0

        added = 0
        for entry in raw:
            try:
                method = str(entry.get("method") or "GET").upper()
                url_raw = str(entry.get("url") or "")
                if not url_raw:
                    continue
                full_url = urljoin(current_url, url_raw)
                if not is_same_host(full_url, target_host, target_port):
                    continue
                self.captured_xhr.append({
                    "source_page": current_url,
                    "method": method,
                    "url": full_url,
                    "body": entry.get("body"),
                    "headers": entry.get("headers") or {},
                })
                added += 1
            except Exception:
                continue
        return added

    # ----------------------------------------------------------------
    async def _drain_requests(
        self, page, current_url: str,
        target_host: str, target_port: int | None,
    ) -> int:
        """Drain ``page._dast_requests`` into ``self.captured_xhr``."""
        try:
            raw = getattr(page, "_dast_requests", None)
            if not raw:
                return 0
            entries = list(raw)
            raw.clear()
        except Exception as e:
            logger.debug("Request drain failed: %s", e)
            return 0

        added = 0
        for entry in entries:
            try:
                method = str(entry.get("method") or "GET").upper()
                url_raw = str(entry.get("url") or "")
                if not url_raw:
                    continue
                if not is_same_host(url_raw, target_host, target_port):
                    continue
                body = entry.get("body")
                self.captured_xhr.append({
                    "source_page": current_url,
                    "method": method,
                    "url": url_raw,
                    "body": body if isinstance(body, str) else None,
                    "headers": entry.get("headers") or {},
                })
                added += 1
            except Exception:
                continue
        return added

    # ----------------------------------------------------------------
    async def _restore_page(self, page, current_url: str) -> None:
        """Navigate back to the page under test if a prior pass moved."""
        try:
            if page.url != current_url:
                await page.goto(
                    current_url,
                    wait_until="domcontentloaded",
                    timeout=8000,
                )
                await asyncio.sleep(0.4)
        except Exception:
            pass

    # ----------------------------------------------------------------
    async def _click_forms_and_capture(
        self, page, current_url: str,
    ) -> bool:
        """Fill and submit the best safe form on the page."""
        if not getattr(self.config, "enable_form_click", True):
            return False

        try:
            result = await page.evaluate(
                _SUBMIT_FIRST_SAFE_FORM_JS,
                sorted(self._submitted_forms),
            )
        except Exception as e:
            logger.debug("Form submit probe failed: %s", e)
            return False

        if not result:
            return False

        logger.info(
            "Form submitted on %s: action=%r method=%s button=%r score=%d",
            current_url,
            (result.get("action") or "")[:80],
            result.get("method", "?"),
            result.get("buttonText", ""),
            result.get("score", 0),
        )
        self.forms_submitted += 1
        _sig = result.get("signature") or (
            f"{result.get('method','')}|"
            f"{result.get('action','')}|"
            f"{result.get('buttonText','')}")
        self._submitted_forms.add(_sig)

        try:
            await page.wait_for_load_state(
                "domcontentloaded", timeout=3000,
            )
        except Exception:
            pass
        await asyncio.sleep(0.7)

        return True

    # ----------------------------------------------------------------
    async def _click_intent_button_and_capture(
        self, page, current_url: str,
    ) -> bool:
        """Click the highest-scoring intent-labelled button on the page."""
        if not getattr(self.config, "enable_button_click", True):
            return False

        try:
            result = await page.evaluate(_CLICK_INTENT_BUTTON_JS)
        except Exception as e:
            logger.debug("Button click probe failed: %s", e)
            return False

        if not result:
            return False

        logger.info(
            "Button clicked on %s: text=%r score=%d",
            current_url,
            result.get("text", ""),
            result.get("score", 0),
        )
        self.buttons_clicked += 1

        try:
            await page.wait_for_load_state(
                "domcontentloaded", timeout=2000,
            )
        except Exception:
            pass
        await asyncio.sleep(1.0)

        return True

    # ----------------------------------------------------------------
    async def crawl(
        self,
        start_url: str,
        target_host: str,
        target_port: int | None = None,
        seed_urls=None,
        authenticated: bool = False,
    ) -> AsyncIterator[CrawlPage]:
        visited: Set[str] = set()
        queued: Set[str] = set()
        template_count: Dict[str, int] = {}
        # Priority frontier: (-priority, insertion sequence, url, depth).
        # The sequence preserves BFS order for equal scores, and gives
        # exact BFS when prioritization is disabled.
        frontier: List[Tuple[int, int, str, int]] = []
        seq = _iter_count()
        prioritize = bool(getattr(self.config, "prioritize_pages", True))

        def _push(u: str, d: int, boost: int = 0) -> None:
            prio = (page_priority(u, d) if prioritize else 0) + boost
            heapq.heappush(frontier, (-prio, next(seq), u, d))

        self.authenticated = bool(authenticated)
        self.auth_pages_visited = 0
        self.warnings = []
        seeds = [normalize_url(u) for u in (seed_urls or [])
                 if u and not is_logout_url(u)]
        self._auth_prefix = auth_area_prefix(seeds[0]) if seeds else ""
        start_norm = normalize_url(start_url)
        # Post-login landing first: it is the only page guaranteed to
        # link into the authenticated area.
        for _i, _seed in enumerate(seeds):
            if _seed not in queued:
                _push(_seed, 0, boost=1000 - _i)
                queued.add(_seed)
        if start_norm not in queued:
            _push(start_norm, 0)
            queued.add(start_norm)
        self.visited_urls = []
        self.discovered = len(queued)
        self.visited_count = 0
        self.queued = len(frontier)

        # --- Umbrella Discovery ---
        try:
            hidden_urls = await self._discover_hidden_urls(start_url, target_host, target_port)
            for h_url in hidden_urls:
                h_norm = normalize_url(h_url)
                if is_logout_url(h_norm):
                    continue
                if authenticated and "/login" in h_norm.lower():
                    continue
                if h_norm not in queued:
                    _push(h_norm, 1, boost=-40 if authenticated else 0)
                    queued.add(h_norm)
                    self.discovered += 1
            self.queued = len(frontier)
        except Exception as e:
            logger.debug("Umbrella discovery failed: %s", e)
        # --------------------------

        count = 0
        started_at = time.time()

        max_pages = self.config.target_max_pages or None
        max_per_template = getattr(self.config, "max_per_template", 1)

        while frontier:
            if max_pages is not None and count >= max_pages:
                logger.warning("Page cap reached (%d)", max_pages)
                self.truncated = True
                self.warnings.append(
                    f"Crawl stopped at page limit ({max_pages} pages): "
                    f"coverage is partial; {len(frontier)} queued "
                    "page(s) were not crawled. Increase "
                    "target_max_pages or use a higher DAST profile "
                    "for fuller coverage."
                )
                break

            elapsed_ms = (time.time() - started_at) * 1000
            if elapsed_ms > self.config.scan_max_duration_ms:
                logger.warning(
                    "Crawl time limit reached (%dms)",
                    self.config.scan_max_duration_ms,
                )
                self.truncated = True
                self.warnings.append(
                    "Crawl stopped at time limit "
                    f"({self.config.scan_max_duration_ms // 60000} min): "
                    f"coverage is partial; {count} page(s) crawled, "
                    f"{len(frontier)} queued page(s) were not crawled. "
                    "Increase scan_max_duration_ms or use a higher "
                    "DAST profile for fuller coverage."
                )
                break

            _, _, url, depth = heapq.heappop(frontier)
            self.queued = len(frontier)

            if depth > self.config.target_max_depth:
                continue

            if not is_same_host(url, target_host, target_port):
                continue

            norm = normalize_url(url)
            if norm in visited:
                continue

            tmpl = template_key(norm)
            if template_count.get(tmpl, 0) >= max_per_template:
                continue

            visited.add(norm)
            self.visited_urls.append(norm)
            template_count[tmpl] = template_count.get(tmpl, 0) + 1
            count += 1
            self.visited_count = count

            page = self.bm.page
            try:
                logger.debug("Visiting [%d] %s", count, norm)
                t0 = time.time()
                response = await page.goto(
                    norm, wait_until="domcontentloaded",
                    timeout=self.config.navigation_timeout,
                )
                status = response.status if response is not None else 0

                try:
                    await page.wait_for_load_state(
                        "networkidle", timeout=10000,
                    )
                except Exception:
                    pass
                await asyncio.sleep(self.config.spa_render_wait_ms / 1000)

                # --- Bootstrap requests (page-load time) ----------
                await self._drain_xhr(
                    page, page.url or norm, target_host, target_port,
                )
                await self._drain_requests(
                    page, page.url or norm, target_host, target_port,
                )

                response_time_ms = int((time.time() - t0) * 1000)
                title = await page.title()
                current_url = page.url

                if not is_same_host(current_url, target_host, target_port):
                    logger.debug(
                        "Page redirected off-scope: %s -> %s",
                        norm, current_url,
                    )
                    continue

                # --- PATCH: Don't skip API endpoints or 405s ---
                if _looks_like_error_page(title or "", status):
                    if status == 405 or "?" in norm or "/api/" in norm.lower():
                        logger.info(
                            "Probing API/Error endpoint anyway: %s (HTTP %d)", 
                            norm, status
                        )
                        # Fall through and yield the page
                    else:
                        logger.debug(
                            "Skipping error page %s (HTTP %d, title=%r)",
                            norm, status, (title or "")[:60],
                        )
                        continue

                # --- Login page detection -------------------------
                try:
                    pw_count = await page.evaluate(
                        """() => document.querySelectorAll(
                            'input[type="password"]'
                        ).length"""
                    )
                    if pw_count and pw_count > 0:
                        self.login_pages_seen += 1
                except Exception:
                    pass

                structure = await page.evaluate(
                    """() => ({
                        forms: document.querySelectorAll('form').length,
                        inputs: document.querySelectorAll(
                            'input, textarea, select').length,
                        scripts: document.querySelectorAll('script').length,
                        links: document.querySelectorAll('a').length,
                    })"""
                )

                links = await page.evaluate(
                    """() => {
                        const out = new Set();
                        document.querySelectorAll('a[href]').forEach(a => {
                            const href = a.getAttribute('href');
                            const rel = (a.getAttribute('rel') || '')
                                .toLowerCase();
                            if (rel.includes('nofollow')) return;
                            if (!href) return;
                            if (href.startsWith('#')) return;
                            if (href.startsWith('javascript:')) return;
                            if (href.startsWith('mailto:')) return;
                            if (href.startsWith('tel:')) return;
                            out.add(href);
                        });
                        return Array.from(out);
                    }"""
                )

                # --- Authenticated-area accounting ----------------
                if authenticated:
                    _path = urlparse(current_url).path or ""
                    _has_logout = any(
                        is_logout_url(urljoin(current_url, _l))
                        for _l in links
                    )
                    if _has_logout or (
                        self._auth_prefix
                        and _path.startswith(self._auth_prefix)
                    ):
                        self.auth_pages_visited += 1
                    elif pw_count and "login" in _path.lower():
                        _w = ("Authenticated session may have expired: "
                              "crawler reached a login page at "
                              f"{current_url}.")
                        if _w not in self.warnings:
                            self.warnings.append(_w)

                # --- Yield to scanner -----------------------------
                yield CrawlPage(
                    url=current_url,
                    title=title or "No title",
                    depth=depth,
                    response_time_ms=response_time_ms,
                    structure=structure,
                )

                # --- Phase 2b: active form submission -------------
                await self._restore_page(page, current_url)
                submitted = await self._click_forms_and_capture(
                    page, current_url,
                )
                if submitted:
                    await self._drain_xhr(
                        page, current_url,
                        target_host, target_port,
                    )
                    await self._drain_requests(
                        page, current_url,
                        target_host, target_port,
                    )

                # --- Phase 2d: intent-labelled buttons ------------
                await self._restore_page(page, current_url)
                clicked = await self._click_intent_button_and_capture(
                    page, current_url,
                )
                if clicked:
                    await self._drain_xhr(
                        page, current_url,
                        target_host, target_port,
                    )
                    await self._drain_requests(
                        page, current_url,
                        target_host, target_port,
                    )

                # --- Link discovery -------------------------------
                for link in links:
                    try:
                        full = urljoin(current_url, link)
                        if not is_same_host(
                            full, target_host, target_port,
                        ):
                            continue
                        nl = normalize_url(full)
                        if is_logout_url(nl):
                            continue
                        if nl in visited or nl in queued:
                            continue
                        lt = template_key(nl)
                        if template_count.get(lt, 0) >= max_per_template:
                            continue
                        _boost = 60 if (
                            authenticated and self._auth_prefix
                            and urlparse(nl).path.startswith(
                                self._auth_prefix)
                        ) else 0
                        _push(nl, depth + 1, boost=_boost)
                        queued.add(nl)
                        self.discovered += 1
                        self.queued = len(frontier)
                    except Exception:
                        continue
            except Exception as e:
                logger.debug("Page failed: %s — %s", norm, e)
                continue

        if authenticated and not self.auth_pages_visited:
            self.warnings.append(
                "Authenticated session was established but the crawl "
                "reached no authenticated pages; login-protected "
                "coverage may be missing."
            )