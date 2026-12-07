"""CAPTCHA bypass check.

Discovers forms carrying a CAPTCHA-like field, then submits them twice:
once with the CAPTCHA field removed and once with an arbitrary value. If
either submission is accepted (a 200/302 with no CAPTCHA failure
message), the server-side challenge is not being enforced.

Forms whose only "CAPTCHA" is a hidden client-side field with no visible
challenge widget are also reported — that control can simply be deleted
or rewritten by an attacker.
"""
from __future__ import annotations

import logging
import re
from typing import List, Optional
from urllib.parse import urljoin, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_TIMEOUT_MS = 8000
_ARBITRARY_CAPTCHA = "FUSEN12345"

_CAPTCHA_NAME_RE = re.compile(
    r"captcha|verify|humancheck|human_check|g-recaptcha|h-captcha|"
    r"security_code|verification|^code$",
    re.IGNORECASE,
)

# Phrases that specifically mean the CAPTCHA check *rejected* the
# submission. Generic words like "captcha" are deliberately absent —
# the original form page contains its own label and must not count as
# a failure signal.
_CAPTCHA_FAIL_RE = re.compile(
    r"invalid captcha|incorrect captcha|wrong captcha|"
    r"captcha (?:is )?(?:invalid|incorrect|wrong|missing|required|expired)|"
    r"verification (?:code )?(?:failed|invalid|incorrect|wrong)|"
    r"invalid verification|human verification failed|"
    r"please (?:complete|enter|solve) the captcha|"
    r"challenge failed|recaptcha.{0,40}(?:failed|invalid|expired)|"
    r"bot detected|are you a robot",
    re.IGNORECASE,
)

# A 200 with no failure text is not proof the CAPTCHA was bypassed —
# the form is often simply re-rendered. Require a real success signal
# that is absent from the original form page.
_CAPTCHA_SUCCESS_RE = re.compile(
    r"successfully|welcome|thank you|confirmation|"
    r"check your (?:email|inbox)|password (?:has been )?(?:sent|reset)|"
    r"registration complete|account created|"
    r"request (?:has been )?submitted",
    re.IGNORECASE,
)
_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL,
)


def _visible_text(html: str) -> str:
    return _SCRIPT_STYLE_RE.sub(" ", html or "")


async def _discover_captcha_forms(page: Page) -> List[dict]:
    try:
        return await page.evaluate(
            """() => {
                const out = [];
                const re = /captcha|verify|humancheck|human_check|g-recaptcha|h-captcha|security_code|verification|^code$/i;
                for (const form of Array.from(
                        document.querySelectorAll('form'))) {
                    const fields = [];
                    for (const el of form.querySelectorAll(
                            'input, textarea, select')) {
                        const name = el.name || el.id || '';
                        if (!name) continue;
                        const cls = (typeof el.className === 'string')
                            ? el.className : '';
                        const isCaptcha = re.test(name) || re.test(cls)
                            || re.test(el.id || '');
                        const type = (el.type || el.tagName || '')
                            .toLowerCase();
                        let hidden = (type === 'hidden');
                        try {
                            const st = getComputedStyle(el);
                            if (st.display === 'none'
                                    || st.visibility === 'hidden'
                                    || el.offsetParent === null) {
                                hidden = true;
                            }
                        } catch (e) {}
                        fields.push({
                            name: name, type: type, value: el.value || '',
                            isCaptcha: isCaptcha, hidden: hidden,
                        });
                    }
                    const captchaFields = fields.filter(f => f.isCaptcha);
                    if (!captchaFields.length) continue;

                    let visibleChallenge = false;
                    const widgets = document.querySelectorAll(
                        'iframe, img, div, span, section');
                    for (const el of widgets) {
                        const cls = (typeof el.className === 'string')
                            ? el.className : '';
                        const marker = cls + ' ' + (el.id || '')
                            + ' ' + (el.getAttribute('src') || '');
                        if (!/captcha|recaptcha|hcaptcha/i.test(marker)) {
                            continue;
                        }
                        try {
                            const st = getComputedStyle(el);
                            if (st.display !== 'none'
                                    && st.visibility !== 'hidden'
                                    && el.offsetParent !== null) {
                                visibleChallenge = true;
                                break;
                            }
                        } catch (e) {}
                    }

                    out.push({
                        action: form.getAttribute('action') || '',
                        method: (form.getAttribute('method') || 'GET')
                            .toUpperCase(),
                        fields: fields,
                        hiddenOnly: captchaFields.every(f => f.hidden)
                            && !visibleChallenge,
                    });
                }
                return out;
            }"""
        ) or []
    except Exception as e:
        logger.debug("captcha: form discovery failed: %s", e)
        return []


def _payload(fields: List[dict], omit: bool) -> dict:
    data: dict = {}
    for f in fields:
        name = f.get("name", "")
        ftype = (f.get("type") or "").lower()
        if not name:
            continue
        if f.get("isCaptcha"):
            if omit:
                continue
            data[name] = _ARBITRARY_CAPTCHA
            continue
        if ftype in ("submit", "button", "reset", "image", "file"):
            continue
        if ftype == "hidden":
            data[name] = f.get("value", "")
        elif ftype == "password":
            data[name] = "FusenWrongPass1!"
        elif ftype == "email":
            data[name] = "fusen-probe@example.com"
        else:
            data[name] = f.get("value") or "fusen-probe"
    return data


async def _submit(
    context: BrowserContext, method: str, target: str, data: dict,
) -> Optional[tuple]:
    try:
        if method == "GET":
            resp = await context.request.get(
                target, params=data,
                timeout=_TIMEOUT_MS, max_redirects=0,
            )
        else:
            resp = await context.request.post(
                target, form=data,
                timeout=_TIMEOUT_MS, max_redirects=0,
            )
        try:
            body = await resp.text()
        except Exception:
            body = ""
        return resp.status, body or ""
    except Exception as e:
        logger.debug("captcha: submit to %s failed: %s", target, e)
        return None


def _accepted(status: int, body: str, baseline: str) -> Optional[str]:
    """Return the success marker proving acceptance, or None.

    Needs a valid baseline from the original form page: without it a
    200 plus the word "success" inside a script tag used to be enough
    to report a bypass on a form that was merely re-rendered.
    """
    if status not in (200, 302):
        return None
    if _CAPTCHA_FAIL_RE.search(body or ""):
        return None
    if not baseline:
        return None
    visible = _visible_text(body).lower()
    base = _visible_text(baseline).lower()
    for match in _CAPTCHA_SUCCESS_RE.finditer(visible):
        marker = match.group(0).lower()
        if marker not in base:
            return marker
    return None


async def _baseline_body(context: BrowserContext, target: str) -> str:
    try:
        resp = await context.request.get(
            target, timeout=_TIMEOUT_MS, max_redirects=0,
        )
        return (await resp.text()) or ""
    except Exception:
        return ""


class CaptchaCheck(BaseCheck):
    """Confirms a CAPTCHA that can be omitted or trivially satisfied."""

    name = "captcha-bypass"

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            parsed = urlparse(url)
            forms = await _discover_captcha_forms(page)
            for form in forms[:3]:  # bound work on large pages
                action = (form.get("action") or "").strip()
                target = urljoin(url, action) if action else url
                if urlparse(target).netloc not in ("", parsed.netloc):
                    continue

                evidence_lines: List[str] = []
                hidden_only = bool(form.get("hiddenOnly"))
                accepted_by = None
                success_marker = ""
                baseline = await _baseline_body(context, target)

                for omit, label in ((True, "captcha field removed"),
                                    (False, "arbitrary captcha value")):
                    result = await _submit(
                        context, form.get("method") or "POST", target,
                        _payload(form.get("fields") or [], omit=omit),
                    )
                    if result is None:
                        continue
                    status, body = result
                    accepted = _accepted(status, body, baseline)
                    marker = (
                        "captcha failure marker present"
                        if _CAPTCHA_FAIL_RE.search(body)
                        else "no captcha failure marker"
                    )
                    evidence_lines.append(
                        f"  - {label}: status {status}, {marker}, "
                        f"success signal: {accepted or 'none'}"
                    )
                    if accepted and accepted_by is None:
                        accepted_by = label
                        success_marker = accepted

                if not accepted_by and not hidden_only:
                    continue

                if hidden_only:
                    evidence_lines.append(
                        "  - CAPTCHA is a hidden-only client-side field "
                        "with no visible challenge widget"
                    )

                vt = get_vuln_type("captcha_bypass")
                reason = (
                    f"Submission with {accepted_by} was accepted "
                    f"(success signal {success_marker!r}, absent from "
                    f"the original form page)."
                    if accepted_by else
                    "The only CAPTCHA control is a hidden client-side "
                    "field, which an attacker can remove or rewrite."
                )
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:CAPTCHA-BYPASS-CONFIRMED",
                    category=vt.label,
                    url=target,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"The CAPTCHA on form {target!r} is not enforced "
                        f"server-side. {reason} An automated client can "
                        f"solve the protected action without passing a "
                        f"real human challenge."
                    ),
                    evidence=(
                        f"Form action: {target}\n"
                        f"Submission variants:\n"
                        + "\n".join(evidence_lines)
                        + f"\nRequests sent: {len(evidence_lines)}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[target],
                    payload=accepted_by or "hidden-only client-side captcha",
                ))
                break  # one confirmed bypass per page is enough
        except Exception as e:
            logger.debug("captcha: check failed on %s: %s", url, e)
        return out
