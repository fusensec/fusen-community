"""Unrestricted file-upload check (page-scoped).

Discovers file inputs on the current page and POSTs tiny, non-destructive
probe files to each enclosing form. A finding is emitted only when the
artifact is actually stored and retrievable: the upload response must
reveal a path/URL and a follow-up GET must return the harmless marker with
an executable/content-type signal (executed PHP, a PHP content-type, or an
SVG served with its ``onload`` intact). A bare 200 with generic success
text is never treated as evidence.
"""
from __future__ import annotations

import logging
import posixpath
import re
import secrets
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

# Hard per-page budgets.
MAX_FORMS = 2
MAX_POSTS_PER_PAGE = 8
MAX_GETS_PER_PAGE = 4
MAX_POSTS_PER_FORM = 4
MAX_GETS_PER_FORM = 2
TIMEOUT_MS = 8000

MARKER_PREFIX = "FUSEN_UPLOAD_PROBE_"
PHP_CONTENT_TYPES = (
    "x-httpd-php", "application/x-php", "application/php", "text/x-php",
)
_UPLOAD_EXT = r"\.(?:php\d?|phtml|svg|txt|jpe?g|png|gif)(?:\?|$)"

_DISCOVER_JS = """() => Array.from(
    document.querySelectorAll('input[type="file"]')
).slice(0, 2).map(i => {
    const f = i.form;
    // Include every named field — hidden inputs AND the submit button.
    // Many endpoints (e.g. DVWA) only process the upload when the submit
    // control's name/value is part of the POST body.
    const fields = {};
    if (f) {
        f.querySelectorAll('input, textarea, select').forEach(el => {
            if (el.type === 'file') return;
            const n = el.getAttribute('name');
            if (n) fields[n] = el.value || '';
        });
    }
    return {
        name: i.name || i.id || 'file',
        action: f ? (f.getAttribute('action') || '') : '',
        method: f ? (f.getAttribute('method') || 'post') : 'post',
        enctype: f ? (f.getAttribute('enctype') || '') : '',
        fields: fields
    };
})"""


def _probe_cases(marker: str, skip_destructive: bool) -> List[Dict[str, object]]:
    """Build the bounded, benign probe set.

    ``executable`` marks PHP-execution probes (extension bypass and MIME
    confusion) that are omitted when destructive probes must be skipped.
    """
    php = f'<?php echo "{marker}"; ?>'
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        "onload=\"this.setAttribute('data-fusen','" + marker + "')\">"
        "<text>" + marker + "</text></svg>"
    )
    cases: List[Dict[str, object]] = [
        {  # plain PHP — the most common unrestricted-upload case; must be
           # first so the per-form slice always includes it.
            "kind": "php", "filename": "shell.php",
            "content_type": "application/x-php", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
        {  # extension bypass
            "kind": "php", "filename": "shell.php5",
            "content_type": "application/x-php", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
        {  # MIME confusion: image/png declared, PHP body
            "kind": "php", "filename": "shell.png",
            "content_type": "image/png", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
        {  # magic-byte prefix
            "kind": "php", "filename": "shell.gif",
            "content_type": "image/gif", "body": "GIF89a" + php,
            "executable": False,
        },
        {  # stored XSS via SVG onload
            "kind": "svg", "filename": "shell.svg",
            "content_type": "image/svg+xml", "body": svg,
            "executable": False,
        },
        {  # extension bypass (alternate handler)
            "kind": "php", "filename": "shell.phtml",
            "content_type": "application/x-httpd-php", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
        {  # filename path traversal
            "kind": "traversal", "filename": "../../fusen-probe.txt",
            "content_type": "text/plain", "body": marker,
            "executable": False,
        },
        {  # double extension
            "kind": "php", "filename": "shell.php.jpg",
            "content_type": "image/jpeg", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
        {  # mixed-case extension
            "kind": "php", "filename": "shell.pHp",
            "content_type": "application/x-php", "body": php,
            # Echo-only marker: benign even on a permissive target. It
            # must survive skip_destructive or unrestricted uploads go
            # completely undetected.
            "executable": False,
        },
    ]
    if skip_destructive:
        cases = [c for c in cases if not c["executable"]]
    return cases


def _extract_paths(body: str, filename: str) -> List[str]:
    """Pull candidate stored paths/URLs out of an upload response body."""
    if filename.lower() not in body.lower() and not re.search(
        _UPLOAD_EXT, body, re.IGNORECASE,
    ):
        return []
    found: List[str] = []
    # Quoted values (JSON strings, src="...", href='...').
    for match in re.finditer(r"[\"']([^\"'\s<>]{1,300})[\"']", body):
        value = match.group(1)
        if filename.lower() in value.lower() or re.search(
            _UPLOAD_EXT, value, re.IGNORECASE,
        ):
            if value.startswith(("http://", "https://", "/")) or "/" in value:
                found.append(value)
    # Bare absolute paths / URLs.
    for match in re.finditer(r"(https?://[^\s\"'<>]+|/[^\s\"'<>]+)", body):
        value = match.group(1).rstrip("\\,);")
        if filename.lower() in value.lower() or re.search(
            _UPLOAD_EXT, value, re.IGNORECASE,
        ):
            found.append(value)
    seen: set = set()
    ordered: List[str] = []
    for value in found:
        # DVWA-style responses print "../../hackable/uploads/x.php";
        # the regex picks up "/../hackable/uploads/x.php". Normalize the
        # dot segments so urljoin produces the real web path.
        if value.startswith("/"):
            value = posixpath.normpath(value)
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    # A full HTML page contains many unrelated links; the path that names
    # the file we just uploaded is the only useful candidate and must not
    # be pushed out by the [:3] cap.
    ordered.sort(key=lambda v: filename.lower() not in v.lower())
    return ordered[:3]


def _in_scope(candidate: str, target_host: str) -> bool:
    """Do not follow a retrieved URL off the scanned host."""
    host = urlparse(candidate).netloc.lower()
    if not host or not target_host:
        return True
    return target_host.lower() in host


def _positive_signal(
    body: str, content_type: str, marker: str, case: Dict[str, object],
) -> Optional[str]:
    """Return a human-readable confirmation signal, or None."""
    low = body.lower()
    if marker.lower() not in low:
        return None
    ctype = (content_type or "").lower()

    if case["kind"] == "svg":
        if "image/svg+xml" in ctype and "onload" in low:
            return "SVG served as image/svg+xml with the onload handler intact"
        return None

    if any(p in ctype for p in PHP_CONTENT_TYPES):
        return f"stored file served with executable PHP content-type ({ctype.strip()})"

    # PHP that actually executed returns the echoed marker without the
    # original <?php source tags. A plain text dump keeps the tags and
    # therefore does not confirm execution.
    if case["kind"] == "php" and "<?php" not in low and "<?=" not in low:
        return "PHP echo executed for the stored probe (marker returned without source tags)"

    return None


class FileUploadCheck(BaseCheck):
    name = "file-upload"

    def __init__(self, config, confirmer=None):
        super().__init__(config)
        self.confirmer = confirmer

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        marker = MARKER_PREFIX + secrets.token_hex(6)

        waf = getattr(self.config, "waf_evasion", None)
        skip_destructive = bool(waf and getattr(waf, "skip_destructive", False))
        cases = _probe_cases(marker, skip_destructive)

        try:
            inputs = await page.evaluate(_DISCOVER_JS)
        except Exception as exc:
            logger.debug("file-upload: form discovery failed: %s", exc)
            return out

        posts_used = 0
        gets_used = 0

        for form_index, field_info in enumerate(inputs[:MAX_FORMS]):
            field_name = field_info.get("name") or "file"
            action = urljoin(url, field_info.get("action") or "")

            # Spread the probe set across discovered forms so each form
            # receives a varied set of cases within the page-wide budget.
            form_cases = cases[form_index::MAX_FORMS][:MAX_POSTS_PER_FORM]
            form_gets = 0
            confirmed: Optional[Dict[str, str]] = None

            for case in form_cases:
                if posts_used >= MAX_POSTS_PER_PAGE:
                    break
                posts_used += 1
                filename = str(case["filename"])
                content_type = str(case["content_type"])

                try:
                    multipart_data: Dict[str, object] = {
                        str(k): str(v)
                        for k, v in (field_info.get("fields") or {}).items()
                        if str(k) != field_name
                    }
                    multipart_data[field_name] = {
                        "name": filename,
                        "mimeType": content_type,
                        "buffer": str(case["body"]).encode("utf-8"),
                    }
                    resp = await context.request.post(
                        action,
                        multipart=multipart_data,
                        timeout=TIMEOUT_MS,
                    )
                    post_body = await resp.text()
                    post_ct = resp.headers.get("content-type") or ""
                except Exception as exc:
                    logger.debug("file-upload: POST %s failed: %s", filename, exc)
                    continue

                signal = _positive_signal(post_body, post_ct, marker, case)
                if signal:
                    confirmed = {
                        "case_filename": filename,
                        "case_content_type": content_type,
                        "retrieval_url": action,
                        "signal": signal,
                    }
                    break

                # The upload response must reveal a stored path before a
                # follow-up GET can prove the artifact is retrievable.
                candidates = _extract_paths(post_body, filename)
                derived = urljoin(action, filename)
                if derived not in candidates:
                    candidates.append(derived)

                for candidate in candidates:
                    if (gets_used >= MAX_GETS_PER_PAGE
                            or form_gets >= MAX_GETS_PER_FORM):
                        break
                    retrieval_url = urljoin(action, candidate)
                    if not _in_scope(retrieval_url, target_host):
                        continue
                    gets_used += 1
                    form_gets += 1
                    try:
                        fetched = await context.request.get(
                            retrieval_url, timeout=TIMEOUT_MS,
                        )
                        fetched_body = await fetched.text()
                        fetched_ct = fetched.headers.get("content-type") or ""
                    except Exception as exc:
                        logger.debug(
                            "file-upload: GET %s failed: %s", retrieval_url, exc,
                        )
                        continue

                    signal = _positive_signal(
                        fetched_body, fetched_ct, marker, case,
                    )
                    if signal:
                        confirmed = {
                            "case_filename": filename,
                            "case_content_type": content_type,
                            "retrieval_url": retrieval_url,
                            "signal": signal,
                        }
                        break

                if confirmed:
                    break

            if not confirmed:
                continue

            poc = await capture_poc_if_enabled(
                page, self.config,
                payload=confirmed['case_filename'],
            )
            vt = get_vuln_type("file_upload")
            evidence = (
                f"Benign probe '{confirmed['case_filename']}' "
                f"(Content-Type: {confirmed['case_content_type']}) was stored "
                f"and retrieved from {confirmed['retrieval_url']}; "
                f"{confirmed['signal']}."
            )
            out.append(Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:FILE_UPLOAD-CONFIRMED",
                category=vt.label,
                url=url,
                field_name=field_name,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    "The upload endpoint accepted a crafted probe file and "
                    "served it from a web-accessible location with an unsafe "
                    "content-type or executed its contents, confirming an "
                    "unrestricted file upload."
                ),
                evidence=evidence,
                evidence_type=EvidenceType.STATIC.value,
                payload=(
                    f"{confirmed['case_filename']} | "
                    f"{confirmed['case_content_type']}"
                ),
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=poc,
            ))

        return out
