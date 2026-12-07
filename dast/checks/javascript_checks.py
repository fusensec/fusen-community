"""Client-side-only validation bypass check.

Finds forms that rely on browser-side validation (``required``,
``pattern``, ``type=email``, ``minlength`` or a JS ``onsubmit``
validator) and posts deliberately invalid values straight to the
form action with ``context.request.post``, skipping JavaScript.
A 2xx/3xx response without validation-error markers means the
server never re-checks the input — the validation is cosmetic.
"""
from __future__ import annotations

import logging
import re
from typing import Dict, List
from urllib.parse import urlencode, urljoin

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

# Success/error words inside <script>/<style> are code, not user-visible
# confirmation. Compare only rendered text when deciding if a form was
# actually accepted.
_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL,
)


def _visible_text(html: str) -> str:
    return _SCRIPT_STYLE_RE.sub(" ", html or "")


_TIMEOUT_MS = 8000
_MAX_FORMS = 2
_MAX_PROBES_PER_FORM = 3
_MAX_REQUESTS = 6
_ACCEPT_STATUSES = (200, 201, 202, 302, 303)

_ERROR_MARKERS = (
    "validation error", "validation failed", "field is required",
    "this field is required", "invalid email", "invalid input",
    "please enter a valid", "must be a valid", "form error",
    "error-message", "error_message", "has-error", "is-invalid",
    "incorrect", "does not match", "not match", "try again",
    "invalid username", "invalid password", "access denied",
)

# A 2xx with no error text is not proof the server accepted the value —
# the same page is often re-rendered. Require an actual success signal.
_SUCCESS_MARKERS = (
    "successfully", "success", "welcome", "logged in", "account created",
    "password changed", "has been updated", "registration complete",
    "thank you for registering", "check your email", "confirmation",
)

_FORM_JS = """() => {
    const out = [];
    for (const form of document.querySelectorAll('form')) {
        let hasValidation = !!form.getAttribute('onsubmit');
        const fields = [];
        for (const el of form.querySelectorAll('input, textarea, select')) {
            const name = el.name || '';
            if (!name) continue;
            const type = (el.getAttribute('type') ||
                (el.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase();
            if (['hidden', 'submit', 'button', 'checkbox', 'radio', 'file']
                    .indexOf(type) >= 0) continue;
            const required = el.hasAttribute('required');
            const pattern = el.getAttribute('pattern') || '';
            const minLength = el.getAttribute('minlength') || '';
            // A password input is NOT a client-side validator — treating
            // every login form as "validation bypass" was a false positive.
            if (required || pattern || type === 'email' || minLength) {
                hasValidation = true;
            }
            fields.push({name: name, type: type, required: required,
                         pattern: pattern, minLength: minLength});
        }
        if (!hasValidation || fields.length === 0) continue;
        out.push({
            action: form.getAttribute('action') || '',
            method: (form.getAttribute('method') || 'GET').toUpperCase(),
            onsubmit: form.getAttribute('onsubmit') || '',
            fields: fields
        });
    }
    return out.slice(0, 2);
}"""


def _invalid_variants(fields: List[dict], onsubmit: str) -> List[Dict[str, str]]:
    """Build up to three deliberately-invalid submissions for a form."""
    base: Dict[str, str] = {}
    for field in fields:
        name = field.get("name", "")
        if not name:
            continue
        ftype = field.get("type", "text")
        if ftype == "email":
            base[name] = "user@example.com"
        elif field.get("minLength"):
            base[name] = "ValidPass123!"
        else:
            base[name] = "test"

    variants: List[Dict[str, str]] = []

    # 1. Empty required fields / values failing a pattern.
    data = dict(base)
    changed = False
    for field in fields:
        if field.get("required") or field.get("pattern"):
            data[field.get("name", "")] = ""
            changed = True
    if changed:
        variants.append(data)

    # 2. Invalid email address.
    data = dict(base)
    changed = False
    for field in fields:
        if field.get("type") == "email":
            data[field.get("name", "")] = "abc"
            changed = True
    if changed:
        variants.append(data)

    # 3. Value that is too short for a declared minlength.
    data = dict(base)
    changed = False
    for field in fields:
        if field.get("minLength"):
            data[field.get("name", "")] = "a"
            changed = True
    if changed:
        variants.append(data)

    if not variants:
        # JS-validator-only form: fall back to empty values.
        variants.append({f.get("name", ""): "" for f in fields if f.get("name")})

    deduped: List[Dict[str, str]] = []
    seen: set = set()
    for variant in variants:
        key = tuple(sorted(variant.items()))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(variant)
    return deduped[:_MAX_PROBES_PER_FORM]


class ClientValidationCheck(BaseCheck):
    """Confirms server-side acceptance of client-rejected values."""

    name = "client-validation"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            forms = await page.evaluate(_FORM_JS) or []
        except Exception as exc:
            logger.debug("Client validation: form discovery failed: %s", exc)
            return out

        requests_used = 0
        for form in forms[:_MAX_FORMS]:
            action = urljoin(url, form.get("action") or "")
            fields = form.get("fields", [])

            # Baseline: what does the endpoint return before submission?
            # The invalid POST must differ from this AND carry a success
            # signal — otherwise it is just the form re-rendered.
            # A failed baseline (status 0) gives no comparison point, so
            # the form must be skipped rather than reported on a guess.
            try:
                baseline = await context.request.get(
                    action, timeout=_TIMEOUT_MS,
                )
                baseline_body = (await baseline.text()).lower()
                baseline_status = baseline.status
            except Exception:
                baseline_body = ""
                baseline_status = 0
            if baseline_status <= 0:
                logger.debug(
                    "Client validation: baseline fetch failed for %s; "
                    "skipping", action,
                )
                continue
            baseline_body = _visible_text(baseline_body)

            validators = []
            if form.get("onsubmit"):
                validators.append("onsubmit")
            for field in fields:
                bits = [field.get("type", "text")]
                if field.get("required"):
                    bits.append("required")
                if field.get("pattern"):
                    bits.append("pattern")
                if field.get("minLength"):
                    bits.append(f"minlength={field['minLength']}")
                validators.append(
                    f"{field.get('name', '')}({','.join(bits)})"
                )
            validator_desc = "; ".join(validators)

            for data in _invalid_variants(fields, form.get("onsubmit", "")):
                if requests_used >= _MAX_REQUESTS:
                    break
                requests_used += 1
                try:
                    response = await context.request.post(
                        action, data=data, timeout=_TIMEOUT_MS,
                    )
                    status = response.status
                    body = await response.text()
                except Exception as exc:
                    logger.debug(
                        "Client validation: POST to %s failed: %s",
                        action, exc,
                    )
                    continue

                if status not in _ACCEPT_STATUSES:
                    continue
                low = _visible_text(body or "").lower()
                if any(marker in low for marker in _ERROR_MARKERS):
                    continue

                # Require a concrete success signal that is absent from
                # the baseline response, or a redirect away from the form.
                success_hit = next(
                    (m for m in _SUCCESS_MARKERS if m in low
                     and m not in baseline_body),
                    None,
                )
                location = (response.headers.get("location") or "").lower()
                redirected = status in (302, 303) and bool(
                    location
                    and location not in ("", url.lower(), action.lower())
                )
                if not (success_hit or redirected):
                    logger.debug(
                        "Client validation: no success signal for %s "
                        "(status=%d, body=%dB)",
                        action, status, len(body),
                    )
                    continue

                encoded = urlencode(data)
                vt = get_vuln_type("client_validation")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:CLIENT-VALIDATION-BYPASS",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="HIGH",
                    confidence_score=85,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=(
                        f"The form at '{action}' relies on client-side "
                        f"validation ({validator_desc}). Posting "
                        f"deliberately invalid values directly to the "
                        f"action, bypassing JavaScript, was accepted by "
                        f"the server (HTTP {status}) with no validation "
                        f"error markers and a success signal "
                        f"({success_hit or 'redirect to ' + location})."
                    ),
                    evidence=(
                        f"POST {action} -> {status}\n"
                        f"Invalid data: {encoded}\n"
                        f"Client-side validators: {validator_desc}\n"
                        f"Success signal: {success_hit or location}\n"
                        f"Baseline status: {baseline_status}"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    payload=encoded,
                    field_name=", ".join(data.keys()),
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url, action],
                ))
                return out

        return out
