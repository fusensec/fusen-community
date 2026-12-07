"""Session fixation check.

Tests whether the application adopts a session identifier chosen by the
attacker. Two vectors are covered:

  * a session ID supplied in the URL query string
    (``?PHPSESSID=<attacker-value>``, ``?sid=...``, ``?JSESSIONID=...``);
  * a hidden session field in a login form.

A request is accepted when the attacker's value comes back in a
``Set-Cookie`` header, appears in the context's cookie jar, or is
reflected in a response that also shows an authenticated state.
"""
from __future__ import annotations

import logging
import re
import secrets
from typing import List, Optional
from urllib.parse import (
    parse_qsl, urlencode, urljoin, urlparse, urlunparse,
)

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_TIMEOUT_MS = 8000
_PARAM_NAMES = ("PHPSESSID", "sid", "JSESSIONID")
_MAX_HIDDEN_FORMS = 2

def _with_query(url: str, name: str, value: str) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[name] = value
    return urlunparse((
        parsed.scheme, parsed.netloc, parsed.path or "/", "",
        urlencode(query), "",
    ))


async def _discover_hidden_session_forms(page: Page) -> List[dict]:
    try:
        return await page.evaluate(
            """() => {
                const out = [];
                const re = /session|phpsessid|jsessionid|sid|asp\\.net_sessionid/i;
                for (const form of Array.from(
                        document.querySelectorAll('form'))) {
                    const fields = [];
                    let hasHiddenSession = false;
                    for (const el of form.querySelectorAll(
                            'input, textarea, select')) {
                        const name = el.name || el.id || '';
                        if (!name) continue;
                        const type = (el.type || el.tagName || '')
                            .toLowerCase();
                        const isSession = (type === 'hidden')
                            && re.test(name);
                        if (isSession) hasHiddenSession = true;
                        fields.push({
                            name: name, type: type, value: el.value || '',
                            isSession: isSession,
                        });
                    }
                    if (!hasHiddenSession) continue;
                    out.push({
                        action: form.getAttribute('action') || '',
                        method: (form.getAttribute('method') || 'GET')
                            .toUpperCase(),
                        fields: fields,
                    });
                }
                return out;
            }"""
        ) or []
    except Exception as e:
        logger.debug("session-fixation: form discovery failed: %s", e)
        return []


def _form_payload(fields: List[dict], value: str) -> dict:
    data: dict = {}
    for f in fields:
        name = f.get("name", "")
        ftype = (f.get("type") or "").lower()
        if not name:
            continue
        if ftype in ("submit", "button", "reset", "image", "file"):
            continue
        if f.get("isSession"):
            data[name] = value
        elif ftype == "hidden":
            data[name] = f.get("value", "")
        elif ftype == "password":
            data[name] = "FusenWrongPass1!"
        elif ftype == "email":
            data[name] = "fusen-probe@example.com"
        else:
            data[name] = f.get("value") or "fusen-probe"
    return data


async def _honored(
    context: BrowserContext, url: str, value: str, body: str,
    set_cookie: str,
) -> Optional[str]:
    """Return a description of how the value was honored, or None."""
    if value in (set_cookie or ""):
        return "attacker value echoed in Set-Cookie header"

    try:
        cookies = await context.cookies(url)
    except Exception as e:
        logger.debug("session-fixation: cookie read failed: %s", e)
        cookies = []
    if any(c.get("value") == value for c in cookies or []):
        return "attacker value adopted in the browser cookie jar"

    # Reflection in the HTML body is NOT proof the identifier was
    # adopted: the value was sent in the query string, so any page that
    # echoes query parameters or has a site-wide nav bar ("Sign Out",
    # "Profile") matched the old check. Only a Set-Cookie echo or the
    # browser cookie jar proves real session fixation.
    return None


class SessionFixationCheck(BaseCheck):
    """Confirms that an attacker-controlled session ID is accepted."""

    name = "session-fixation"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_urls: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        try:
            if url in self._tested_urls:
                return out
            self._tested_urls.add(url)

            parsed = urlparse(url)
            value = "fusenfix" + secrets.token_hex(8)
            evidence_lines: List[str] = []
            honored_by: Optional[str] = None

            for name in _PARAM_NAMES:
                probe_url = _with_query(url, name, value)
                try:
                    resp = await context.request.get(
                        probe_url, timeout=_TIMEOUT_MS, max_redirects=0,
                    )
                    set_cookie = resp.headers.get("set-cookie", "") or ""
                    try:
                        body = await resp.text()
                    except Exception:
                        body = ""
                    status = resp.status
                except Exception as e:
                    logger.debug(
                        "session-fixation: request to %s failed: %s",
                        probe_url, e,
                    )
                    continue

                how = await _honored(
                    context, url, value, body, set_cookie,
                )
                evidence_lines.append(
                    f"  - GET {probe_url} -> {status}: "
                    f"{how or 'not accepted'}"
                )
                if how and honored_by is None:
                    honored_by = f"query parameter {name} ({how})"

            if honored_by is None:
                for form in (await _discover_hidden_session_forms(page))[
                    :_MAX_HIDDEN_FORMS
                ]:
                    action = (form.get("action") or "").strip()
                    target = urljoin(url, action) if action else url
                    if urlparse(target).netloc not in ("", parsed.netloc):
                        continue
                    try:
                        if form.get("method") == "GET":
                            resp = await context.request.get(
                                target,
                                params=_form_payload(
                                    form.get("fields") or [], value,
                                ),
                                timeout=_TIMEOUT_MS, max_redirects=0,
                            )
                        else:
                            resp = await context.request.post(
                                target,
                                form=_form_payload(
                                    form.get("fields") or [], value,
                                ),
                                timeout=_TIMEOUT_MS, max_redirects=0,
                            )
                        set_cookie = resp.headers.get("set-cookie", "") or ""
                        try:
                            body = await resp.text()
                        except Exception:
                            body = ""
                        status = resp.status
                    except Exception as e:
                        logger.debug(
                            "session-fixation: form submit to %s "
                            "failed: %s", target, e,
                        )
                        continue

                    how = await _honored(
                        context, url, value, body, set_cookie,
                    )
                    evidence_lines.append(
                        f"  - hidden session field in form {target} "
                        f"-> {status}: {how or 'not accepted'}"
                    )
                    if how and honored_by is None:
                        honored_by = f"hidden session field ({how})"

            if honored_by is None:
                return out

            vt = get_vuln_type("session_fixation")
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:SESSION_FIXATION-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"The application accepts an attacker-chosen session "
                    f"identifier ({value}) supplied via {honored_by}. A "
                    f"victim can be forced to authenticate with this known "
                    f"ID, after which the attacker can reuse it to take "
                    f"over the victim's session."
                ),
                evidence=(
                    f"Attacker-controlled session ID: {value}\n"
                    f"Accepted via: {honored_by}\n"
                    f"Probes:\n" + "\n".join(evidence_lines)
                ),
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                payload=value,
            ))
        except Exception as e:
            logger.debug("session-fixation: check failed on %s: %s", url, e)
        return out
