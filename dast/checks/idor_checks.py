"""Page-scoped IDOR candidate check.

Mutates numeric id-like query parameters (and id-like form fields sent
as JSON) and compares status/hash/size against a baseline. A differing
200 response is reported only as an UNCERTAIN candidate: ownership
cannot be established without a second authenticated identity.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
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


_ID_NAMES = {
    "id", "uid", "_id", "user_id", "account", "invoice",
    "order", "doc", "file_id",
}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"
)

_ERROR_MARKERS = (
    "name=\"password\"", "type=\"password\"", "sign in", "log in",
    "login required", "404", "not found", "page not found",
    "no route matched",
)

_FORM_SCRIPT = """
() => Array.from(document.querySelectorAll('form')).map(function (f) {
    var fields = [];
    Array.prototype.forEach.call(
        f.querySelectorAll('input[name],select[name],textarea[name]'),
        function (el) {
            fields.push({
                name: el.getAttribute('name') || '',
                value: el.value || ''
            });
        }
    );
    return { action: f.getAttribute('action') || '', fields: fields };
})
"""


def _is_id_param(name: str) -> bool:
    low = (name or "").lower()
    return low in _ID_NAMES or low.endswith("_id")


def _numeric_mutations(value) -> Optional[List[str]]:
    """Return string mutations for a numeric value, else None."""
    try:
        v = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    out: List[str] = []
    for n in (v + 1, v - 1, v + 2, v + 10, 0):
        s = str(n)
        if s not in out:
            out.append(s)
    return out


def _has_error_marker(body: str) -> bool:
    low = (body or "").lower()
    return any(m in low for m in _ERROR_MARKERS)


async def _measure(resp) -> tuple:
    body = await resp.text()
    raw = (body or "").encode("utf-8", "replace")
    return (
        resp.status,
        hashlib.sha256(raw).hexdigest(),
        len(raw),
        body or "",
    )


async def _fetch_get(context: BrowserContext, url: str) -> Optional[tuple]:
    try:
        resp = await context.request.get(
            url, timeout=8000, max_redirects=0,
        )
        return await _measure(resp)
    except Exception as e:
        logger.debug("IDOR: GET %s failed: %s", url, e)
        return None


async def _fetch_post(
    context: BrowserContext, url: str, payload: dict,
) -> Optional[tuple]:
    try:
        resp = await context.request.post(
            url,
            data=json.dumps(payload),
            headers={"Content-Type": "application/json"},
            timeout=8000,
            max_redirects=0,
        )
        return await _measure(resp)
    except Exception as e:
        logger.debug("IDOR: POST %s failed: %s", url, e)
        return None


def _is_candidate(base: tuple, mut: tuple) -> bool:
    b_status, b_hash, b_len, b_body = base
    m_status, m_hash, m_len, m_body = mut
    return (
        m_status == 200
        and b_hash != m_hash
        and abs(m_len - b_len) > 100
        and not _has_error_marker(b_body)
        and not _has_error_marker(m_body)
    )


def _make_finding(
    param: str, original: str, mutated: str,
    base: tuple, mut: tuple, url: str, vt,
) -> Finding:
    b_status, b_hash, b_len, _ = base
    m_status, m_hash, m_len, _ = mut
    return Finding(
        source=FindingSource.DAST.value,
        rule_id="DAST:IDOR-CANDIDATE",
        category=vt.label,
        url=url,
        field_name=param,
        severity=vt.default_severity,
        confidence="MEDIUM",
        confidence_score=70,
        cwe=[vt.cwe], owasp=[vt.owasp],
        description=(
            f"Changing parameter '{param}' from '{original}' to "
            f"'{mutated}' returned HTTP 200 with materially different "
            f"content (body hash and size changed). This is an IDOR "
            f"candidate only: a second authenticated identity is "
            f"required to confirm ownership of the referenced object "
            f"before this can be classified as a true positive."
        ),
        evidence=(
            f"Baseline: param={param} value={original} "
            f"status={b_status} size={b_len} hash={b_hash}\n"
            f"Mutated:  param={param} value={mutated} "
            f"status={m_status} size={m_len} hash={m_hash}"
        ),
        evidence_type=EvidenceType.STATIC.value,
        payload=f"{param}={mutated}",
        impact="An attacker may read or modify another user's data.",
        mitigation=vt.default_mitigation,
        verdict="UNCERTAIN",
        affected_urls=[url],
    )


class IdorCheck(BaseCheck):
    name = "idor"

    def __init__(self, config, confirmer=None):
        super().__init__(config)
        # Kept for pipeline symmetry; candidates are not auto-confirmed.
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        budget = {"remaining": 14, "post": 0}
        vt = get_vuln_type("idor")

        def spend(is_post: bool = False) -> bool:
            if budget["remaining"] <= 0:
                return False
            if is_post and budget["post"] >= 3:
                return False
            budget["remaining"] -= 1
            if is_post:
                budget["post"] += 1
            return True

        # --- Query-parameter phase -----------------------------------
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        selected = [(k, v) for k, v in pairs if _is_id_param(k)][:2]

        for param, value in selected:
            if len(out) >= 2 or budget["remaining"] <= 0:
                break
            mutations = _numeric_mutations(value)
            if mutations is None:
                if _UUID_RE.match(str(value).strip()):
                    logger.debug(
                        "IDOR: skipping UUID param '%s' (cross-endpoint "
                        "context needed)", param,
                    )
                else:
                    logger.debug(
                        "IDOR: skipping non-numeric param '%s' value %r",
                        param, value,
                    )
                continue
            if not spend():
                break
            base = await _fetch_get(context, url)
            if base is None:
                continue
            for mut_value in mutations:
                if len(out) >= 2 or budget["remaining"] <= 0:
                    break
                new_pairs = [
                    (k, mut_value if k == param else v) for k, v in pairs
                ]
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    "", urlencode(new_pairs), "",
                ))
                if not spend():
                    break
                mut = await _fetch_get(context, test_url)
                if mut is None:
                    continue
                if _is_candidate(base, mut):
                    out.append(_make_finding(
                        param, value, mut_value, base, mut, url, vt,
                    ))
                    break  # one candidate per param keeps the page bounded

        # --- POST JSON form phase ------------------------------------
        if len(out) < 2 and budget["remaining"] > 0 and budget["post"] < 3:
            try:
                forms = await page.evaluate(_FORM_SCRIPT) or []
            except Exception as e:
                logger.debug("IDOR: form discovery failed: %s", e)
                forms = []
            for form in forms:
                if (len(out) >= 2 or budget["remaining"] <= 0
                        or budget["post"] >= 3):
                    break
                fields = form.get("fields") or []
                body = {
                    f.get("name", ""): f.get("value", "")
                    for f in fields if f.get("name")
                }
                chosen = None
                for f in fields:
                    fname = f.get("name") or ""
                    fval = f.get("value") or ""
                    if (_is_id_param(fname)
                            and _numeric_mutations(fval) is not None):
                        chosen = (fname, fval)
                        break
                if chosen is None:
                    continue
                pname, pval = chosen
                action = form.get("action") or ""
                post_url = urljoin(url, action) if action else url
                if not spend(True):
                    break
                base = await _fetch_post(context, post_url, body)
                if base is None:
                    continue
                for mv in _numeric_mutations(pval)[:2]:
                    if len(out) >= 2 or not spend(True):
                        break
                    test_body = dict(body)
                    test_body[pname] = mv
                    mut = await _fetch_post(context, post_url, test_body)
                    if mut is None:
                        continue
                    if _is_candidate(base, mut):
                        out.append(_make_finding(
                            pname, pval, mv, base, mut, url, vt,
                        ))
                        break

        return out
