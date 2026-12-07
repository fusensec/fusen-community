"""Dynamic injection testing with the smart classifier.

Two behavioral changes in this revision:

  1. ``build_payload_set()`` is called with ``language=self._language_hint()``
     so SQLi and RCE payload sets include language-appropriate
     payloads at the front of the list. A C# target sees
     ``WAITFOR DELAY`` first; a PHP target sees ``SLEEP(5)`` first.

  2. ``PageContext.adjust()`` now reads ``detected_languages`` and
     ``detected_frameworks`` — the framework boosts fire even
     when a page's first 8 KB of HTML has no framework markers.
     Handled inside ``page_context.py``; this file needs no
     change for it, but the change is what makes the boost
     visible here.

Everything else — the classification loop, the boolean probe,
XSS marker substitution, PoC capture, and the confirmation
pipeline — is unchanged.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
import time
import uuid
from typing import Callable, List, Optional
from urllib.parse import (
    parse_qsl, urlencode, urlparse, urlunparse,
)

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding
from shared.llm_client import OllamaClient
from shared.text_utils import (
    fix_php_sigil,
    strip_section_labels as _strip_labels,
)

from .confirmer import (
    BooleanResult,
    ConfirmationResult,
    FindingConfirmer,
)
from .field_classifier import FieldSignal, classify_field
from .page_context import PageContext, probe_page_context
from .payloads import build_payload_set
from .signal_accumulator import ResponseSignals, SignalAccumulator
from .vuln_types import REGISTRY, VulnType, get as get_vuln_type
from .waf_context import detected_waf

logger = logging.getLogger(__name__)


_ERROR_URL_TOKENS = (
    "/undefined", "/null", "/error", "/404", "/500",
    "/notfound", "/not-found", "/page-not-found",
)
_ERROR_TITLE_RE = re.compile(
    r"\b(404|not\s*found|page\s+not\s+found|"
    r"access\s+denied|forbidden|unauthorized|"
    r"internal\s+server\s+error|undefined)\b",
    re.IGNORECASE,
)


def _is_error_url(url: str) -> bool:
    if not url:
        return False
    lower = url.lower()
    return any(tok in lower for tok in _ERROR_URL_TOKENS)


def _is_error_title(title: str) -> bool:
    if not title:
        return False
    return bool(_ERROR_TITLE_RE.search(title))


_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _validate_screenshot(
    b64_data: Optional[str], min_bytes: int = 3_000,
) -> Optional[str]:
    if not b64_data:
        return None
    try:
        raw = base64.b64decode(b64_data, validate=False)
    except Exception:
        return None
    if not raw or len(raw) < min_bytes:
        return None
    if not raw.startswith(_PNG_MAGIC):
        return None
    return b64_data


def _detect_response_signals(
    baseline: str, response: str, payload: str,
) -> ResponseSignals:
    signals = ResponseSignals()
    if not response:
        return signals

    if payload and payload in response:
        signals.reflected_input = True

    if payload:
        escaped = (
            payload.replace("<", "&lt;")
                   .replace(">", "&gt;")
                   .replace('"', "&quot;")
        )
        if escaped in response and payload not in response:
            signals.html_escaped = True

    sql_patterns = (
        "SQL syntax", "SQLException", "ORA-", "PostgreSQL.*ERROR",
        "Unclosed quotation mark", "SQLite/JDBCDriver",
        "You have an error in your SQL syntax",
    )
    if any(re.search(p, response, re.IGNORECASE) for p in sql_patterns):
        if not any(
            re.search(p, baseline, re.IGNORECASE) for p in sql_patterns
        ):
            signals.sql_error = True

    nosql_patterns = (
        "MongoError", "MongoServerError", "CastError",
        "BSONTypeError", "Cannot apply $",
    )
    if any(re.search(p, response, re.IGNORECASE) for p in nosql_patterns):
        signals.nosql_error = True

    if "49" in response and "49" not in baseline:
        if re.search(r"\{\{\s*7\s*\*\s*7\s*\}\}", payload):
            signals.template_rendered = True
    if "7777777" in response and "7777777" not in baseline:
        signals.template_rendered = True

    waf_body_signatures = (
        "Request blocked", "Access Denied", "Web Application Firewall",
        "cf-error", "Incapsula incident", "ModSecurity",
    )
    if any(
        sig.lower() in response.lower()
        for sig in waf_body_signatures
    ):
        signals.waf_blocked = True

    if re.search(
        r"\b500\b|\bInternal Server Error\b", response[:1000],
    ):
        signals.server_error = True

    if response and baseline and response != baseline:
        len_diff = abs(len(response) - len(baseline))
        if len_diff > 200:
            signals.body_differs = True

    return signals


def _rebuild_url(parsed, param_name: str, value: str) -> str:
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    new_pairs = [
        (k, value if k == param_name else v) for k, v in pairs
    ]
    return urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        urlencode(new_pairs),
        parsed.fragment,
    ))


def _fallback_tail_steps(
    vuln_type: str, evidence_type: str,
) -> List[str]:
    if evidence_type == "timing":
        return [
            "Measure the server response time for the request and "
            "record the elapsed milliseconds.",
            f"Compare the payload response time against the "
            f"baseline to confirm the {vuln_type.upper()} delay.",
        ]
    return [
        f"Submit the form and inspect the server response for "
        f"evidence of {vuln_type.upper()} execution.",
        "Document the response with the observed output as proof "
        "of the finding.",
    ]


def _default_severity(
    vt: VulnType, evidence_type: str, confidence: int,
) -> str:
    if evidence_type == "visual" and confidence >= 90:
        return vt.default_severity
    if evidence_type == "visual" and confidence >= 70:
        return vt.default_severity
    if evidence_type == "timing" and confidence >= 80:
        if vt.default_severity == "CRITICAL":
            return "HIGH"
        return vt.default_severity
    if evidence_type == "timing":
        return "MEDIUM"
    return vt.default_severity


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


def _dedupe_steps(steps: List[str]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for step in steps:
        if not step:
            continue
        key = " ".join(str(step).lower().split())
        if key in seen:
            continue
        seen.add(key)
        out.append(step)
    return out


class DynamicTester:
    """Tests form fields and URL params with payloads."""

    def __init__(
        self,
        config,
        confirmer: FindingConfirmer,
        llm_client: Optional[OllamaClient] = None,
        rate=None,
        tech_stack=None,
    ) -> None:
        self.config = config
        self.confirmer = confirmer
        self.llm = llm_client
        self._rate = rate
        self.tech_stack = tech_stack
        self._last_elapsed: int = 0
        self._pending_screenshot: Optional[str] = None
        self._xss_dialog_message: str = ""
        self._signals: Optional[SignalAccumulator] = None
        self._tested_forms: set = set()

    def _signals_for_scan(self) -> SignalAccumulator:
        if self._signals is None:
            self._signals = SignalAccumulator()
        return self._signals

    def _language_hint(self) -> str:
        """Return the dominant language from the tech stack, or ""."""
        if self.tech_stack is None:
            return ""
        langs = getattr(self.tech_stack, "languages", {}) or {}
        if not langs:
            return ""
        return max(langs, key=langs.get)

    async def _throttle(self) -> None:
        if self._rate is not None:
            await self._rate.acquire()

    async def test_page(
        self,
        page: Page,
        context: BrowserContext,
        url: str,
        scan_type: str,
        target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        if _is_error_url(url):
            logger.debug("Skipping error URL: %s", url)
            return out

        try:
            title = await page.title()
        except Exception:
            title = ""
        if _is_error_title(title or ""):
            logger.debug("Skipping error page: %s", url)
            return out

        try:
            form_count = await page.locator("form").count()
        except Exception:
            return out
        if form_count == 0:
            return out

        try:
            response = await page.goto(
                url, wait_until="domcontentloaded",
            )
        except Exception:
            response = None
        ctx = await probe_page_context(
            page, response, tech_stack=self.tech_stack,
        )

        signals_acc = self._signals_for_scan()

        for fi in range(min(form_count, 3)):
            form = page.locator("form").nth(fi)
            inputs = form.locator(
                'input:not([type="hidden"]):not([type="submit"])'
                ':not([type="button"]), textarea, select'
            )
            try:
                input_count = await inputs.count()
            except Exception:
                continue

            try:
                action = await form.get_attribute("action") or ""
                field_names = []
                for k in range(input_count):
                    inp_k = inputs.nth(k)
                    nm = (
                        await inp_k.get_attribute("name")
                        or await inp_k.get_attribute("id")
                        or ""
                    )
                    if nm:
                        field_names.append(nm)
                signature = (
                    action.strip(),
                    tuple(sorted(field_names)),
                )
                if signature in self._tested_forms:
                    logger.debug(
                        "form=%s action=%r skipped "
                        "(signature already tested)",
                        fi, action,
                    )
                    continue
                self._tested_forms.add(signature)
            except Exception:
                pass

            for ii in range(min(input_count, 5)):
                inp = inputs.nth(ii)
                try:
                    raw_name = await inp.get_attribute("name")
                    raw_id = await inp.get_attribute("id")
                    input_type = (
                        await inp.get_attribute("type") or "text"
                    )
                except Exception:
                    continue
                field_name = raw_name or raw_id or f"input-{ii}"

                candidates = classify_field(
                    field_name, input_type,
                    tech_stack=self.tech_stack,
                )
                if not candidates:
                    continue

                candidates = ctx.adjust(candidates)
                candidates = signals_acc.adjust(candidates)

                final = [
                    c for c in candidates if c.weight >= 40
                ][:4]
                if not final:
                    logger.debug(
                        "field=%s skipped (all below threshold)",
                        field_name,
                    )
                    continue

                if scan_type != "all":
                    final = [
                        c for c in final
                        if c.vuln_type == scan_type
                    ]
                    if not final:
                        continue

                logger.debug(
                    "field=%s type=%s -> %s",
                    field_name, input_type,
                    [(c.vuln_type, c.weight) for c in final],
                )

                try:
                    await self._throttle()
                    await page.goto(
                        url, wait_until="domcontentloaded",
                    )
                    await asyncio.sleep(0.4)
                    baseline_body = await self._baseline(
                        page, inp, url,
                    )
                except Exception:
                    continue

                baseline_elapsed = self._last_elapsed
                signals_acc.record_field_tested()

                any_hit = False
                for sig in final:
                    if any_hit:
                        try:
                            await self._throttle()
                            await page.goto(
                                url, wait_until="domcontentloaded",
                            )
                            await asyncio.sleep(0.5)
                        except Exception:
                            pass

                    finding = await self._test_field(
                        page, inp, url, field_name, input_type,
                        sig.vuln_type, baseline_body,
                        baseline_elapsed, target_host,
                    )
                    if finding:
                        out.append(finding)
                        signals_acc.record_confirmation(
                            sig.vuln_type
                        )
                        any_hit = True

        logger.info("Signal summary: %s", signals_acc.summary())
        return out

    async def test_url_params(
        self,
        page: Page,
        context: BrowserContext,
        url: str,
        scan_type: str,
        target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        if _is_error_url(url):
            return out

        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            return out

        try:
            await self._throttle()
            response = await page.goto(
                url, wait_until="domcontentloaded",
            )
        except Exception:
            response = None
        ctx = await probe_page_context(
            page, response, tech_stack=self.tech_stack,
        )
        signals_acc = self._signals_for_scan()

        for param_name, _original in params[:5]:
            candidates = classify_field(
                param_name, "text",
                tech_stack=self.tech_stack,
            )
            if not candidates:
                continue

            candidates = ctx.adjust(candidates)
            candidates = signals_acc.adjust(candidates)

            final = [c for c in candidates if c.weight >= 40][:3]
            if not final:
                logger.debug(
                    "url_param=%s skipped (all below threshold)",
                    param_name,
                )
                continue

            if scan_type != "all":
                final = [
                    c for c in final if c.vuln_type == scan_type
                ]
                if not final:
                    continue

            logger.debug(
                "url_param=%s -> %s",
                param_name,
                [(c.vuln_type, c.weight) for c in final],
            )

            benign = f"benign_{int(time.time())}"
            baseline_url = _rebuild_url(parsed, param_name, benign)
            try:
                await self._throttle()
                await page.goto(
                    baseline_url, wait_until="domcontentloaded",
                )
                baseline_body = await page.content()
            except Exception:
                baseline_body = ""

            signals_acc.record_field_tested()

            any_hit = False
            for sig in final:
                if any_hit:
                    try:
                        await self._throttle()
                        await page.goto(
                            url, wait_until="domcontentloaded",
                        )
                        await asyncio.sleep(0.5)
                    except Exception:
                        pass

                finding = await self._test_url_param(
                    page, parsed, param_name, sig.vuln_type,
                    baseline_body, 0, target_host,
                )
                if finding:
                    out.append(finding)
                    signals_acc.record_confirmation(
                        sig.vuln_type
                    )
                    any_hit = True

        return out

    async def _baseline(self, page: Page, inp, url: str) -> str:
        try:
            await inp.fill("")
            await inp.fill(f"benign_{int(time.time())}")
        except Exception:
            return ""

        t0 = time.time()
        await self._submit_form(page, inp)
        self._last_elapsed = int((time.time() - t0) * 1000)

        try:
            body = await page.content()
        except Exception:
            body = ""

        try:
            await page.goto(url, wait_until="domcontentloaded")
            await asyncio.sleep(0.3)
        except Exception:
            pass
        return body

    async def _test_field(
        self,
        page: Page,
        inp,
        url: str,
        field_name: str,
        input_type: str,
        vtype: str,
        baseline_body: str,
        baseline_elapsed: int,
        target_host: str,
    ) -> Optional[Finding]:
        vt = get_vuln_type(vtype)
        waf = self.config.waf_evasion
        waf_name = detected_waf(self.config)
        lang = self._language_hint()

        payloads = build_payload_set(
            vuln_type=vtype,
            waf_level=waf.level,
            include_latest=True,
            include_evasion=waf.enabled,
            max_evasion=waf.max_evasion_payloads_per_input,
            waf_name=waf_name,
            language=lang,
        )
        if waf.enabled and waf.skip_destructive and vt.is_destructive:
            payloads = build_payload_set(
                vuln_type=vtype,
                waf_level="light",
                include_latest=True,
                include_evasion=False,
                waf_name=waf_name,
                language=lang,
            )

        if not payloads:
            return None

        boolean_result: Optional[BooleanResult] = None
        if vtype == "sqli" and self.config.enable_boolean_sqli:
            boolean_result = await self._boolean_probe(
                page, inp, url,
            )

        async def _submit(pg, payload):
            try:
                await inp.fill("")
                await inp.fill(payload)
            except Exception:
                pass
            await self._submit_form(pg, inp)
            return pg.url

        logger.debug(
            "Testing field=%s vtype=%s payloads=%d "
            "(evasion=%s level=%s waf=%s lang=%s)",
            field_name, vtype, len(payloads),
            "on" if waf.enabled else "off", waf.level,
            waf_name or "-", lang or "-",
        )

        return await self._test_injection(
            page=page,
            vtype=vtype,
            payloads=payloads,
            field_name=field_name,
            input_type=input_type,
            baseline_body=baseline_body,
            baseline_elapsed=baseline_elapsed,
            target_host=target_host,
            source_url=url,
            prepare_submit=_submit,
            boolean_result=boolean_result,
        )

    async def _test_url_param(
        self,
        page: Page,
        parsed,
        param_name: str,
        vtype: str,
        baseline_body: str,
        baseline_elapsed: int,
        target_host: str,
    ) -> Optional[Finding]:
        vt = get_vuln_type(vtype)
        waf = self.config.waf_evasion
        waf_name = detected_waf(self.config)
        lang = self._language_hint()

        payloads = build_payload_set(
            vuln_type=vtype,
            waf_level=waf.level,
            include_latest=True,
            include_evasion=waf.enabled,
            max_evasion=waf.max_evasion_payloads_per_input,
            waf_name=waf_name,
            language=lang,
        )
        if waf.enabled and waf.skip_destructive and vt.is_destructive:
            payloads = build_payload_set(
                vuln_type=vtype,
                waf_level="light",
                include_latest=True,
                include_evasion=False,
                waf_name=waf_name,
                language=lang,
            )

        if not payloads:
            return None

        source_url = urlunparse(parsed)

        async def _submit(pg, payload):
            test_url = _rebuild_url(parsed, param_name, payload)
            await pg.goto(
                test_url,
                wait_until="domcontentloaded",
                timeout=self.config.navigation_timeout,
            )
            return pg.url

        logger.debug(
            "Testing url_param=%s vtype=%s payloads=%d "
            "(evasion=%s level=%s waf=%s lang=%s)",
            param_name, vtype, len(payloads),
            "on" if waf.enabled else "off", waf.level,
            waf_name or "-", lang or "-",
        )

        return await self._test_injection(
            page=page,
            vtype=vtype,
            payloads=payloads,
            field_name=param_name,
            input_type="url_param",
            baseline_body=baseline_body,
            baseline_elapsed=baseline_elapsed,
            target_host=target_host,
            source_url=source_url,
            prepare_submit=_submit,
            boolean_result=None,
        )

    async def _test_injection(
        self,
        page: Page,
        vtype: str,
        payloads: List[str],
        field_name: str,
        input_type: str,
        baseline_body: str,
        baseline_elapsed: int,
        target_host: str,
        source_url: str,
        prepare_submit: Callable,
        boolean_result: Optional[BooleanResult] = None,
    ) -> Optional[Finding]:
        if not payloads:
            return None

        max_attempts = min(
            self.config.max_payloads_per_input, len(payloads),
        )
        field_budget_ms = self.config.field_budget_ms
        field_start = time.time()

        self._pending_screenshot = None

        for pi in range(max_attempts):
            if (
                time.time() - field_start
            ) * 1000 > field_budget_ms:
                logger.debug(
                    "Field budget exceeded for %s", vtype,
                )
                break

            payload = payloads[pi]
            try:
                marker = f"XSS_{uuid.uuid4().hex[:12]}"
                submit_payload = payload
                marker_substituted = False
                if vtype == "xss":
                    submit_payload, marker_substituted = (
                        _substitute_marker(payload, marker)
                    )

                xss_triggered = False
                dialog_message = ""

                async def dialog_handler(dialog):
                    nonlocal xss_triggered, dialog_message
                    try:
                        msg = dialog.message or ""
                        dialog_message = msg
                        if marker_substituted:
                            if marker in msg:
                                xss_triggered = True
                        else:
                            xss_triggered = True
                    except Exception:
                        pass
                    try:
                        await dialog.dismiss()
                    except Exception:
                        pass

                handler_installed = False
                if vtype == "xss":
                    try:
                        page.on("dialog", dialog_handler)
                        handler_installed = True
                    except Exception:
                        pass

                await self._throttle()

                t0 = time.time()
                try:
                    after_url = await prepare_submit(
                        page, submit_payload,
                    )
                except Exception as e:
                    logger.debug("Submit failed: %s", e)
                    if handler_installed:
                        try:
                            page.remove_listener(
                                "dialog", dialog_handler,
                            )
                        except Exception:
                            pass
                    continue
                elapsed = int((time.time() - t0) * 1000)

                if vtype == "xss":
                    await asyncio.sleep(0.4)

                if handler_installed:
                    try:
                        page.remove_listener(
                            "dialog", dialog_handler,
                        )
                    except Exception:
                        pass

                if vtype == "xss" and xss_triggered:
                    self._xss_dialog_message = dialog_message
                    await self._capture_poc(
                        page, dialog_message=dialog_message,
                    )

                if urlparse(after_url).hostname != target_host:
                    try:
                        await page.goto(
                            source_url,
                            wait_until="domcontentloaded",
                        )
                    except Exception:
                        pass
                    break

                response = await page.content()

                signals = _detect_response_signals(
                    baseline_body, response, submit_payload,
                )
                self._signals_for_scan().record_signals(signals)

                result = self.confirmer.confirm(
                    vtype, submit_payload, response, baseline_body,
                    elapsed, baseline_elapsed, boolean_result,
                    xss_triggered,
                )

                if result.confirmed and result.confidence >= 70:
                    if self._pending_screenshot is None:
                        await self._capture_poc(page)

                    logger.info(
                        "Confirmed %s at %s (confidence %d%%)",
                        vtype.upper(),
                        _short_url(after_url or source_url),
                        result.confidence,
                    )
                    return await self._build_finding(
                        page, source_url, after_url, field_name,
                        input_type, vtype, submit_payload, result,
                        marker,
                        xss_triggered=xss_triggered,
                        marker_substituted=marker_substituted,
                    )

                self._pending_screenshot = None

                try:
                    await page.goto(
                        source_url, wait_until="domcontentloaded",
                    )
                except Exception:
                    break
                await asyncio.sleep(
                    self.config.inter_request_delay_ms / 1000,
                )
            except Exception as e:
                logger.debug("Payload attempt failed: %s", e)
                continue

        return None

    async def _capture_poc(
        self, page: Page, dialog_message: str = "",
    ) -> None:
        """Capture the viewport, optionally with the XSS alert box shown.

        Native JS dialogs are dismissed before Playwright can screenshot, so
        for a confirmed XSS we re-create the dialog as an in-page overlay
        with the exact message the target produced, screenshot it, then
        remove the overlay.
        """
        if not self.config.capture_poc_screenshots:
            return
        try:
            await page.wait_for_load_state(
                "domcontentloaded", timeout=3000,
            )
        except Exception:
            pass
        try:
            await asyncio.sleep(0.5)
        except Exception:
            pass

        overlay_id = "__fusen_xss_alert"
        if dialog_message:
            try:
                import json
                payload = json.dumps({"id": overlay_id, "message": dialog_message})
                await page.evaluate(
                    """(arg) => {
                        const data = JSON.parse(arg);
                        const old = document.getElementById(data.id);
                        if (old) old.remove();
                        const wrap = document.createElement('div');
                        wrap.id = data.id;
                        wrap.setAttribute('style',
                            'position:fixed;top:0;left:0;width:100vw;height:100vh;' +
                            'background:rgba(0,0,0,.45);z-index:2147483647;' +
                            'display:flex;align-items:center;justify-content:center;');
                        const box = document.createElement('div');
                        box.setAttribute('style',
                            'min-width:320px;max-width:80vw;background:#f1f1f1;' +
                            'border:2px solid #333;box-shadow:0 8px 30px rgba(0,0,0,.5);' +
                            'padding:16px 18px;font:14px Arial,sans-serif;color:#111;');
                        const title = document.createElement('div');
                        title.textContent = 'alert';
                        title.setAttribute('style','font-weight:bold;margin-bottom:10px;');
                        const msg = document.createElement('div');
                        msg.textContent = data.message;
                        msg.setAttribute('style','word-break:break-all;margin-bottom:14px;');
                        const btn = document.createElement('button');
                        btn.textContent = 'OK';
                        btn.setAttribute('style','padding:5px 18px;float:right;');
                        box.appendChild(title); box.appendChild(msg); box.appendChild(btn);
                        wrap.appendChild(box);
                        (document.body || document.documentElement).appendChild(wrap);
                    }""",
                    payload,
                )
            except Exception as e:
                logger.debug("XSS alert overlay injection failed: %s", e)

        try:
            raw = await page.screenshot(
                type="png", full_page=False,
                animations="disabled",
            )
            candidate = base64.b64encode(raw).decode("ascii")
            self._pending_screenshot = _validate_screenshot(candidate)
        except Exception as e:
            logger.debug("Screenshot failed: %s", e)
            self._pending_screenshot = None
        finally:
            if dialog_message:
                try:
                    await page.evaluate(
                        "(id) => { const e = document.getElementById(id); "
                        "if (e) e.remove(); }",
                        overlay_id,
                    )
                except Exception:
                    pass

    async def _boolean_probe(
        self, page: Page, inp, url: str,
    ) -> Optional[BooleanResult]:
        if _is_error_url(url):
            return None
        try:
            if _is_error_title(await page.title() or ""):
                return None
        except Exception:
            pass

        try:
            await inp.fill("")
            await inp.fill("' AND '1'='1")
            await self._throttle()
            await self._submit_form(page, inp)
            true_body = await page.content()
            await page.goto(url, wait_until="domcontentloaded")

            await inp.fill("")
            await inp.fill("' AND '1'='2")
            await self._throttle()
            await self._submit_form(page, inp)
            false_body = await page.content()
            await page.goto(url, wait_until="domcontentloaded")

            return BooleanResult(
                true_len=len(true_body),
                false_len=len(false_body),
                true_body=true_body,
                false_body=false_body,
            )
        except Exception:
            return None

    async def _submit_form(self, page: Page, inp) -> None:
        clicked = False
        try:
            async with page.expect_navigation(
                wait_until="domcontentloaded",
                timeout=self.config.form_submit_timeout,
            ):
                await inp.evaluate(
                    """el => {
                        const form = el.closest('form');
                        if (!form) return;
                        const btn = form.querySelector(
                            'input[type="submit"], button[type="submit"]');
                        if (btn) btn.click();
                        else form.submit();
                    }"""
                )
                clicked = True
        except Exception:
            pass
        if not clicked:
            return
        await asyncio.sleep(0.5)

    async def _build_finding(
        self,
        page: Page,
        source_url: str,
        submit_url: str,
        field_name: str,
        input_type: str,
        vtype: str,
        payload: str,
        result: ConfirmationResult,
        marker: str,
        xss_triggered: bool = False,
        marker_substituted: bool = False,
    ) -> Finding:
        vt = get_vuln_type(vtype)

        severity = _default_severity(
            vt, result.evidence_type, result.confidence,
        )

        mitigation = vt.default_mitigation
        mitigation = _strip_labels(mitigation) or mitigation
        mitigation = fix_php_sigil(mitigation)

        steps: List[str] = [
            f"Submit payload '{payload}' to the '{field_name}' "
            f"field at {submit_url}.",
        ]
        tail = _fallback_tail_steps(vtype, result.evidence_type)
        steps.extend(tail[:2])
        steps = [_strip_labels(s) for s in steps]
        steps = [fix_php_sigil(s) for s in steps]
        steps = _dedupe_steps(steps)

        description = _build_description(
            vtype=vtype,
            result=result,
            field_name=field_name,
            marker=marker,
            xss_triggered=xss_triggered,
            marker_substituted=marker_substituted,
        )
        description = fix_php_sigil(description)

        screenshot = _validate_screenshot(self._pending_screenshot)
        self._pending_screenshot = None

        return Finding(
            source=FindingSource.DAST.value,
            rule_id=f"DAST:{vtype.upper()}-CONFIRMED",
            category=vt.label,
            url=submit_url,
            field_name=field_name,
            severity=severity,
            confidence=(
                "HIGH" if result.confidence >= 85 else "MEDIUM"
            ),
            confidence_score=result.confidence,
            cwe=[vt.cwe],
            owasp=[vt.owasp],
            description=description,
            evidence=result.evidence,
            evidence_type=result.evidence_type,
            payload=payload,
            mitigation=mitigation,
            verdict="TRUE_POSITIVE",
            exploitation_steps=steps,
            poc_screenshot=screenshot,
            affected_urls=[submit_url],
        )


def _substitute_marker(payload: str, marker: str) -> tuple:
    if not payload:
        return payload, False
    substituted = False
    out = payload
    for old in (
        'alert("XSS")',
        'alert(document.domain)',
        'alert(document.cookie)',
        'alert(1)',
        'alert("1")',
    ):
        if old in out:
            out = out.replace(old, f'alert("{marker}")')
            substituted = True
    for old in ("alert('XSS')", "alert('1')"):
        if old in out:
            out = out.replace(old, f"alert('{marker}')")
            substituted = True
    return out, substituted


def _build_description(
    vtype: str,
    result: ConfirmationResult,
    field_name: str,
    marker: str,
    xss_triggered: bool,
    marker_substituted: bool,
) -> str:
    if vtype == "xss" and xss_triggered:
        if marker_substituted:
            return (
                f"Alert dialog fired with unique marker "
                f"'{marker}' after submitting the payload to the "
                f"'{field_name}' field. The marker appeared in "
                f"the dialog message, confirming DOM execution "
                f"of the injected script."
            )
        return (
            f"Alert dialog fired after submitting the payload to "
            f"the '{field_name}' field. The injected script "
            f"executed in the browser, confirming DOM-based XSS."
        )
    return _strip_labels(result.evidence) or result.evidence