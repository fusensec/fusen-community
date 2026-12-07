"""DAST PDF report."""
from __future__ import annotations

import html as html_mod
import re
import textwrap  # FIX: needed by _code_block()
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, CondPageBreak, HRFlowable, Flowable, Image,
    KeepTogether,
)
from reportlab.lib.units import mm

from core.models import ScanSummary
from core.enums import Verdict
from shared.report_utils import public_engine_label
from shared.text_utils import clean_text
from shared.severity import cvss_for, cvss_display, reconcile_severity

# Backwards-compatible names used by the display tests.
_cvss_for = cvss_for


def _valid_png(value):
    """Return the base64 PNG string if it is a real, non-uniform image."""
    if not value or not isinstance(value, str):
        return None
    import base64 as _b64
    import io as _io
    try:
        raw = _b64.b64decode(value, validate=True)
    except Exception:
        return None
    if len(raw) < 8_000 or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    try:
        from PIL import Image
        img = Image.open(_io.BytesIO(raw)).convert("RGB")
        if all(lo == hi for lo, hi in img.getextrema()):
            return None
    except Exception:
        return None
    return value

from shared.verdict_policy import is_honest
from shared.reporting.charts import (
    SeverityBarChart,
    severity_counts_for,
)

import logging
logger = logging.getLogger(__name__)


NAVY = colors.HexColor("#0B2545")
ACCENT = colors.HexColor("#0EA5E9")
ACCENT_DARK = colors.HexColor("#0369A1")
GRAY_BG = colors.HexColor("#F5F6F8")
GRAY_LINE = colors.HexColor("#D6D9DE")
GRAY_TEXT = colors.HexColor("#555555")
COVER_TOP = colors.HexColor("#0f172a")
COVER_BOTTOM = colors.HexColor("#0B2545")
COVER_LABEL = colors.HexColor("#94a3b8")
COVER_MUTED = colors.HexColor("#cbd5e1")
COVER_BOX_BG = colors.HexColor("#0a0e17")
HEADER_BG = colors.HexColor("#FBF8F1")
HEADER_RULE = colors.HexColor("#C9A227")
HEADER_TEXT = colors.HexColor("#3A3A3A")
OOB_BG = colors.HexColor("#EFF9FF")
OOB_BORDER = colors.HexColor("#0EA5E9")

SEV_COLORS = {
    "CRITICAL": colors.HexColor("#7A0B1F"),
    "HIGH": colors.HexColor("#C0392B"),
    "MEDIUM": colors.HexColor("#E67E22"),
    "LOW": colors.HexColor("#B7950B"),
    "INFO": colors.HexColor("#3498DB"),
    "UNKNOWN": colors.HexColor("#7F8C8D"),
}
SEV_TEXT = {
    "CRITICAL": colors.white, "HIGH": colors.white,
    "MEDIUM": colors.white, "LOW": colors.black,
    "INFO": colors.white, "UNKNOWN": colors.white,
}

OWASP_NAMES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A10:2021": "Server-Side Request Forgery",
}

_SEVERITY_ORDER = {
    "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
    "LOW": 3, "INFO": 4, "UNKNOWN": 5,
}

PAGE_W, PAGE_H = A4
MARGIN = 50
TOP = 72
BOTTOM = 60
CW = PAGE_W - MARGIN * 2


# ====================================================================
# Display helpers
# ====================================================================
def _display_sev(sev):
    return (sev or "UNKNOWN").capitalize()


def _display_verdict(v):
    if not v:
        return "Unknown"
    return v.replace("_", " ").title()


# ``.title()`` destroys acronyms: HttpOnly -> Httponly, SQLi -> Sqli,
# HSTS -> Hsts. Restore the ones that appear in rule labels.
_ACRONYM_FIXES = {
    "Httponly": "HttpOnly",
    "Hsts": "HSTS",
    "Csp": "CSP",
    "Xss": "XSS",
    "Sqli": "SQLi",
    "Ssti": "SSTI",
    "Ssrf": "SSRF",
    "Xxe": "XXE",
    "Rce": "RCE",
    "Idor": "IDOR",
    "Jwt": "JWT",
    "Csrf": "CSRF",
    "Dom": "DOM",
    "Api": "API",
    "Url": "URL",
    "Cors": "CORS",
    "Crlf": "CRLF",
    "Sca": "SCA",
    "Tls": "TLS",
    "Dns": "DNS",
    "Oob": "OOB",
    "Pdf": "PDF",
    "Html": "HTML",
    "Http": "HTTP",
    "Https": "HTTPS",
    "Sql": "SQL",
    "Lfi": "LFI",
    "Rfi": "RFI",
    "Cve": "CVE",
    "Smtp": "SMTP",
    "Ssh": "SSH",
    "Cdn": "CDN",
}


def _fix_acronyms(text: str) -> str:
    if not text:
        return text
    pattern = re.compile(
        r"\b(" + "|".join(map(re.escape, _ACRONYM_FIXES)) + r")\b"
    )
    return pattern.sub(lambda m: _ACRONYM_FIXES[m.group(1)], text)


def _display_rule(rule_id):
    if not rule_id:
        return "Finding"
    name = str(rule_id)

    name = re.sub(r"^#+\s*", "", name)
    name = re.sub(r"^\-+\s*", "", name)

    if name.startswith("DAST:"):
        name = name[len("DAST:"):]
    if name.endswith("-CONFIRMED"):
        name = name[:-len("-CONFIRMED")]
    if name.startswith("HEADER:"):
        return _fix_acronyms(
            name[len("HEADER:"):].replace("-", " ").title()
        )
    if name.startswith("COOKIE:"):
        rest = name[len("COOKIE:"):]
        parts = rest.split(":", 1)
        head = parts[0].replace("-", " ").title()
        tail = parts[1].replace("-", " ").strip() if len(parts) > 1 else ""
        label = f"{head}: {tail.title()}" if tail else head
        return _fix_acronyms(label)
    if name.startswith("CSRF:"):
        return "Missing CSRF Token"
    if name.startswith("OPEN-REDIRECT:"):
        return "Open Redirect"
    if name.startswith("DEFAULT-PAGE:"):
        rest = name[len("DEFAULT-PAGE:"):]
        parts = rest.split(":", 1)
        kind = parts[0].replace("_", " ").strip().lower()
        detail = parts[1] if len(parts) > 1 else ""
        if kind == "info leak":
            return f"Exposed metadata file: {detail}"
        return f"Exposed default page: {detail or kind}"
    if name.startswith("SENSITIVE-DATA:"):
        label = name[len("SENSITIVE-DATA:"):].replace("-", " ")
        return f"Sensitive data in response: {label}"
    if name.startswith("INFO-DISCLOSURE:"):
        label = name[len("INFO-DISCLOSURE:"):].replace("-", " ")
        return f"Information disclosure: {label}"
    return _fix_acronyms(
        name.replace("_", " ").replace("-", " ").strip()
    ) or str(rule_id)


def _owasp_display(f):
    if not f.owasp:
        return "-"
    key = f.owasp[0]
    name = OWASP_NAMES.get(key)
    return f"{key} - {name}" if name else key


# Headers used by BlindSsrfCheck's header injection. Recorded as
# field_name in the finding; rendered as "<name> header" instead
# of "form field '<name>'" so the reader knows the injection
# point is a request header, not a form control.
_KNOWN_SSRF_HEADERS = frozenset({
    "Referer",
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Forwarded-Server",
    "Origin",
    "User-Agent",
})


def _resolve_location(f):
    rid = f.rule_id or ""
    field = f.field_name

    if field:
        if rid.startswith("DAST:GRAPHQL:"):
            return f"GraphQL arg '{field}'"
        if rid.startswith("DAST:OPENAPI:"):
            return f"API param '{field}'"
        if rid.startswith("DAST:XHR:"):
            return f"XHR field '{field}'"
        # Header injection records the header name as field_name.
        # The rule-ID guard prevents mislabelling a form field
        # whose name coincidentally matches a header (e.g. a form
        # input literally named "Origin").
        if (
            rid.startswith("DAST:BLIND_SSRF")
            and field in _KNOWN_SSRF_HEADERS
        ):
            return f"{field} header"
        return f"form field '{field}'"

    if f.category == "Missing Header":
        return "HTTP Response Headers"
    if f.category == "Insecure Cookie":
        return "Cookie header"
    if f.category == "CSRF":
        return "Form submission"
    return "-"


def _fallback_mitigation(f) -> str:
    cwe = f.cwe[0] if f.cwe else ""
    if cwe:
        return (
            f"No specific remediation was generated for this "
            f"finding. Refer to the {cwe} references listed below "
            f"and consult the OWASP Top 10 guidance for this "
            f"vulnerability class."
        )
    return (
        "No specific remediation was generated for this finding. "
        "Consult the OWASP Top 10 guidance for the vulnerability "
        "class indicated by the CWE above."
    )


def _safe_link(url: str, max_len: int = 90) -> str:
    if not url:
        return ""
    display = (
        url if len(url) <= max_len else url[: max_len - 3] + "..."
    )
    safe_url = html_mod.escape(url, quote=True)
    safe_display = html_mod.escape(display)
    return f'<link href="{safe_url}">{safe_display}</link>'


def _runner_status(summary: ScanSummary) -> dict:
    """Component availability for the scope section.

    OOB state comes from ``summary.oob_poller_status``, which the
    scanner records from what actually happened. The old implementation
    inferred it from the absence of a warning string, so a failed
    collaborator probe still rendered as "enabled".
    """
    warnings = " ".join(summary.warnings or []).lower()

    oob_state = str(
        getattr(summary, "oob_poller_status", "") or ""
    ).lower()
    if not oob_state:
        # Older summaries carry no structured state; fall back to the
        # historical warning sniff so existing reports keep rendering.
        oob_state = (
            "failed" if "oob poller failed" in warnings
            else ("unavailable" if "oob collaborator unavailable" in warnings
                  else "ok")
        )

    return {
        "browser": "browser" not in warnings
            or "browser launched" in warnings,
        "xhr": "xhr scan failed" not in warnings,
        "api": "api scan failed" not in warnings,
        "library": "library check failed" not in warnings,
        "oob": oob_state not in ("unavailable", "failed", "not_configured"),
        "oob_state": oob_state,
        "oob_confirmed": int(getattr(
            summary, "oob_confirmed_count", 0,
        ) or 0),
        "oob_dns_only": int(getattr(
            summary, "oob_dns_only_count", 0,
        ) or 0),
    }


_OOB_STATE_LABEL = {
    "unavailable": "unavailable — auth probe failed",
    "failed": "unavailable — poller failed",
    "not_configured": "disabled in config",
    "no_probes": "enabled — no probes submitted",
    "ok": "enabled",
}


# ====================================================================
# Screenshot helpers
# ====================================================================
def _decode_png(b64_data: Optional[str]) -> Optional[bytes]:
    if not b64_data:
        return None
    try:
        import base64
        raw = base64.b64decode(b64_data, validate=False)
    except Exception:
        return None
    if not raw or len(raw) < 3000:
        return None
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    return raw


def _render_screenshot(
    b64_data: Optional[str], max_width: float,
) -> Optional[Image]:
    raw = _decode_png(b64_data)
    if raw is None:
        return None
    try:
        from io import BytesIO
        from PIL import Image as PILImage

        with PILImage.open(BytesIO(raw)) as pil:
            w, h = pil.size

        if w <= 0 or h <= 0:
            return None

        if w > max_width:
            scale = max_width / w
            display_w = max_width
            display_h = h * scale
        else:
            display_w = float(w)
            display_h = float(h)

        MAX_H = 320.0
        if display_h > MAX_H:
            ratio = MAX_H / display_h
            display_h = MAX_H
            display_w = display_w * ratio

        return Image(
            BytesIO(raw),
            width=display_w,
            height=display_h,
        )
    except Exception as e:
        logger.debug("Screenshot render failed: %s", e)
        return None


def _section_rule() -> HRFlowable:
    return HRFlowable(
        width="100%", thickness=0.3, color=GRAY_LINE,
        spaceBefore=4, spaceAfter=6,
    )


# ====================================================================
# Flowables
# ====================================================================
class ColoredHeader(Flowable):
    def __init__(self, text, bg=NAVY, fg=colors.white,
                 height=24, font_size=13):
        super().__init__()
        self.text = text
        self.bg = bg
        self.fg = fg
        self.height = height
        self.font_size = font_size

    def wrap(self, aw, ah):
        self.width = aw
        return aw, self.height

    def draw(self):
        c = self.canv
        c.saveState()
        c.setFillColor(self.bg)
        c.rect(0, 0, self.width, self.height, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, 0, 4, self.height, stroke=0, fill=1)
        c.setFillColor(self.fg)
        c.setFont("Helvetica-Bold", self.font_size)
        c.drawString(12, (self.height - self.font_size) / 2 + 2,
                     self.text)
        c.restoreState()


class KpiBox(Flowable):
    def __init__(self, label, value, color, width, height=52):
        super().__init__()
        self.label = label
        self.value = str(value)
        self.color = color
        self.width = width
        self.height = height

    def wrap(self, aw, ah):
        return self.width, self.height

    def draw(self):
        c = self.canv
        c.setFillColor(GRAY_BG)
        c.rect(0, 0, self.width, self.height, stroke=0, fill=1)
        c.setFillColor(self.color)
        c.rect(0, self.height - 5, self.width, 5, stroke=0, fill=1)
        c.setFont("Helvetica-Bold", 22)
        c.setFillColor(self.color)
        c.drawCentredString(self.width / 2, self.height - 32,
                            self.value)
        c.setFillColor(NAVY)
        c.setFont("Helvetica", 8)
        c.drawCentredString(self.width / 2, 8, self.label.upper())


class CoverPage(Flowable):
    def __init__(self, summary, target_short, counts):
        super().__init__()
        self.summary = summary
        self.target_short = target_short
        self.counts = counts or {}

    def wrap(self, aw, ah):
        return aw, ah

    def draw(self):
        c = self.canv
        c.saveState()
        try:
            self._background(c)
            self._meta(c)
            self._glance(c)
            self._footer(c)
        finally:
            c.restoreState()

    def _background(self, c):
        c.setFillColor(COVER_TOP)
        c.rect(0, PAGE_H * 0.45, PAGE_W, PAGE_H * 0.55,
               stroke=0, fill=1)
        c.setFillColor(COVER_BOTTOM)
        c.rect(0, 0, PAGE_W, PAGE_H * 0.45, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, PAGE_H * 0.45 - 4, PAGE_W, 4, stroke=0, fill=1)

    def _meta(self, c):
        try:
            from shared.logo_draw import draw_fusen_logo
            draw_fusen_logo(c, MARGIN, PAGE_H - 105, size=32)
        except Exception:
            pass

        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica-Bold", 9)
        c.drawString(MARGIN, PAGE_H - 130,
                     "CONFIDENTIAL SECURITY DOCUMENT")

        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 38)
        c.drawString(MARGIN, PAGE_H - 185, "Dynamic Application")
        c.drawString(MARGIN, PAGE_H - 228, "Security Report")

        c.setFillColor(ACCENT)
        c.rect(MARGIN, PAGE_H - 246, 170, 3, stroke=0, fill=1)

        c.setFillColor(COVER_MUTED)
        c.setFont("Helvetica", 13)
        c.drawString(
            MARGIN, PAGE_H - 268,
            "Live application scanning and runtime analysis",
        )

        y = PAGE_H - 318
        rows = [
            ("TARGET", self.summary.target),
            ("SCAN DATE", self.summary.scan_date),
            ("PAGES SCANNED",
             str(getattr(self.summary, "pages_scanned", 0))),
            ("ANALYSIS",
             public_engine_label(self.summary.llm_provider)),
        ]
        for label, value in rows:
            c.setFillColor(COVER_LABEL)
            c.setFont("Helvetica-Bold", 8)
            c.drawString(MARGIN, y, label)
            y -= 14
            c.setFillColor(colors.white)
            c.setFont("Helvetica-Bold", 12)
            text = str(value or "")
            if len(text) > 64:
                text = text[:63] + "..."
            c.drawString(MARGIN, y, text)
            y -= 22

    def _glance(self, c):
        # Grow the box by 15pt when filtered findings exist, and
        # add a line showing the count. Without this, the cover
        # said "16 CONFIRMED OF 16 RAW" while 45 blind probes had
        # been tested and silently dropped.
        filtered = int(self.counts.get("filtered", 0) or 0)
        box_w = 320
        box_h = 165 if filtered > 0 else 150
        x = MARGIN
        y_top = PAGE_H * 0.45 - 40
        y = y_top - box_h

        c.setFillColor(COVER_BOX_BG)
        c.setStrokeColor(ACCENT)
        c.setLineWidth(1)
        c.roundRect(x, y, box_w, box_h, 8, stroke=1, fill=1)

        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica-Bold", 8)
        c.drawString(x + 18, y + box_h - 20, "AT A GLANCE")

        total = int(self.counts.get("total", 0) or 0)
        raw = int(self.counts.get("raw", total) or 0)

        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 30)
        c.drawString(x + 18, y + box_h - 55, str(total))

        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica", 8)
        c.drawString(
            x + 18, y + box_h - 70,
            f"CONFIRMED OF {raw} RAW",
        )

        row_y = y + box_h - 95
        if filtered > 0:
            c.setFillColor(colors.HexColor("#94a3b8"))
            c.setFont("Helvetica-Oblique", 7.5)
            c.drawString(
                x + 18, y + box_h - 84,
                f"{filtered} filtered (see Appendix 7)",
            )
            row_y = y + box_h - 105

        rows = [
            ("Confirmed", "true_positive"),
            ("False positives", "false_positive"),
            ("Uncertain", "uncertain"),
        ]
        for label, key in rows:
            c.setFillColor(COVER_MUTED)
            c.setFont("Helvetica-Bold", 11)
            c.drawString(
                x + 18, row_y,
                f"{self.counts.get(key, 0)} {label}",
            )
            row_y -= 18

    def _footer(self, c):
        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica-Oblique", 8.5)
        c.drawCentredString(
            PAGE_W / 2, 40,
            "This document contains confidential information. "
            "Distribution restricted.",
        )


from reportlab.pdfgen import canvas as pdfcanvas


class NumberedCanvas(pdfcanvas.Canvas):
    def __init__(self, *args, target: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved = []
        self._target = target

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for i, st in enumerate(self._saved):
            self.__dict__.update(st)
            if i > 0:
                self._band()
                self._footer(i, total - 1)
            super().showPage()
        super().save()

    def _band(self):
        band_h = 22
        band_y = PAGE_H - TOP + 12
        band_w = PAGE_W - MARGIN * 2
        self.saveState()
        self.setFillColor(HEADER_BG)
        self.rect(MARGIN, band_y, band_w, band_h,
                  stroke=0, fill=1)
        self.setStrokeColor(HEADER_RULE)
        self.setLineWidth(1.2)
        self.line(MARGIN, band_y, MARGIN + band_w, band_y)
        self.setFillColor(HEADER_TEXT)
        self.setFont("Helvetica-Bold", 9)
        self.drawString(
            MARGIN + 8, band_y + 7,
            "Dynamic Application Security Testing Report",
        )
        short = self._target
        if len(short) > 55:
            short = short[:54] + "..."
        self.setFont("Helvetica", 8.5)
        self.drawRightString(
            MARGIN + band_w - 8, band_y + 7, short,
        )
        self.restoreState()

    def _footer(self, page_index, total):
        bot_y = BOTTOM - 15
        self.setStrokeColor(GRAY_LINE)
        self.setLineWidth(0.4)
        self.line(MARGIN, bot_y, PAGE_W - MARGIN, bot_y)
        self.setFont("Helvetica", 8)
        self.setFillColor(GRAY_TEXT)
        self.drawString(MARGIN, bot_y - 12, "CONFIDENTIAL")
        self.drawRightString(
            PAGE_W - MARGIN, bot_y - 12,
            f"Page {page_index} of {total}",
        )


def _styles():
    styles = getSampleStyleSheet()

    def ensure(name, **kwargs):
        if name not in styles:
            styles.add(ParagraphStyle(name, **kwargs))

    ensure("H1", fontName="Helvetica-Bold", fontSize=18, leading=22,
           textColor=NAVY, spaceBefore=8, spaceAfter=10)
    ensure("H2", fontName="Helvetica-Bold", fontSize=12, leading=16,
           textColor=ACCENT_DARK, spaceBefore=10, spaceAfter=4)
    ensure("Body", fontName="Helvetica", fontSize=9.5, leading=13,
           textColor=colors.black, spaceAfter=6)
    ensure("Small", fontName="Helvetica", fontSize=8.5, leading=12,
           textColor=colors.black, spaceAfter=4)
    ensure("TOCEntry", fontName="Helvetica", fontSize=11, leading=14,
           textColor=ACCENT_DARK, spaceBefore=2, spaceAfter=2)
    # FIX: monospaced style for the Payload / code blocks.
    ensure("Code", fontName="Courier", fontSize=7.5, leading=10,
           textColor=colors.HexColor("#1B1B1B"),
           backColor=GRAY_BG, borderColor=GRAY_LINE, borderWidth=0.4,
           borderPadding=4, spaceBefore=4, spaceAfter=6)
    return styles


class DastReportGenerator:
    def __init__(self, summary, executive_summary="", company=""):
        self.summary = summary
        self.executive_summary = executive_summary or ""
        self.company = company
        self.styles = _styles()
        self._target_short = self._short_target(summary.target)

    @staticmethod
    def _short_target(target):
        return (
            target if len(target) <= 60
            else target[:59] + "..."
        )

    def generate(self, output_path):
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(
            output_path, pagesize=A4,
            leftMargin=MARGIN, rightMargin=MARGIN,
            topMargin=TOP, bottomMargin=BOTTOM,
            title=f"Security Assessment — {self.summary.target}",
            author="Fusen",
        )
        story = []
        story += self._cover()
        story += self._toc()
        story.append(PageBreak())
        story += self._exec_summary()
        story.append(PageBreak())
        story += self._scope()
        story.append(PageBreak())
        story += self._summary_section()
        if self.summary.findings:
            story.append(PageBreak())
            story += self._detailed()
        story += self._recommendations()
        story.append(PageBreak())
        story += self._appendix()

        # Filtered findings appendix. Only rendered when present.
        if getattr(self.summary, "filtered_findings", None):
            story.append(PageBreak())
            story += self._filtered_appendix()

        doc.build(
            story,
            canvasmaker=lambda *a, **kw: NumberedCanvas(
                *a, target=self._target_short, **kw,
            ),
        )
        return output_path

    def _cover(self):
        confirmed = self.summary.verdict_counts.get(
            "TRUE_POSITIVE", 0,
        )
        raw = getattr(
            self.summary, "raw_findings_count", 0,
        ) or self.summary.total_findings
        filtered_count = int(getattr(
            self.summary, "filtered_findings_count", 0,
        ) or 0)
        counts = {
            "total": confirmed,
            "raw": raw,
            "filtered": filtered_count,
            "true_positive": confirmed,
            "false_positive": self.summary.verdict_counts.get(
                "FALSE_POSITIVE", 0),
            "uncertain": self.summary.verdict_counts.get(
                "UNCERTAIN", 0),
        }
        return [
            CoverPage(self.summary, self._target_short, counts),
            PageBreak(),
        ]

    def _toc(self):
        s = self.styles
        story = [
            ColoredHeader("Table of Contents"),
            Spacer(1, 20),
        ]
        entries = [
            "1. Executive Summary",
            "2. Scope & Methodology",
            "3. Findings Summary",
            "4. Detailed Findings",
            "5. Recommendations",
            "6. Appendix: Scan Metadata",
        ]
        if getattr(self.summary, "filtered_findings", None):
            entries.append("7. Appendix: Filtered Findings")

        for entry in entries:
            story.append(Paragraph(entry, s["TOCEntry"]))
            story.append(HRFlowable(
                width="100%", thickness=0.4, color=GRAY_LINE,
                spaceBefore=2, spaceAfter=8,
            ))
        return story

    def _sorted_findings(self):
        return sorted(
            list(self.summary.findings),
            key=lambda f: (
                _SEVERITY_ORDER.get(reconcile_severity(f), 5),
                f.rule_id or "",
            ),
        )

    def _exec_summary(self):
        s = self.styles
        story = [
            ColoredHeader("1. Executive Summary"),
            Spacer(1, 10),
        ]

        confirmed = self.summary.verdict_counts.get(
            "TRUE_POSITIVE", 0,
        )

        paras = []
        if self.executive_summary:
            seen = set()
            for p in self.executive_summary.split("\n\n"):
                p = p.strip()
                if not p:
                    continue
                key = " ".join(p.lower().split())
                if key in seen:
                    continue
                seen.add(key)
                paras.append(p)
        if len(paras) < 3:
            paras = [
                f"A security assessment was performed against "
                f"{self.summary.target} on "
                f"{self.summary.scan_date}. "
                f"{self.summary.pages_scanned} page(s) were "
                f"scanned, producing {confirmed} confirmed "
                f"finding(s).",
                f"Analysis: "
                f"{public_engine_label(self.summary.llm_provider)}. "
                f"Findings were classified by the AI-assisted "
                f"triage stage.",
                "Remediate Critical and High findings first, then "
                "schedule Medium findings for the next sprint.",
            ]

        for p in paras[:3]:
            story.append(Paragraph(html_mod.escape(p), s["Body"]))
            story.append(Spacer(1, 6))

        filtered = int(getattr(
            self.summary, "filtered_findings_count", 0,
        ) or 0)
        if filtered > 0:
            if is_honest():
                filtered_note = (
                    f"<i>{filtered} additional finding(s) were unconfirmed "
                    f"(unconfirmed out-of-band probes, LLM false positives) "
                    f"and are included in scan threshold accounting. "
                    f"They are listed in Appendix 7 for traceability.</i>"
                )
            else:
                filtered_note = (
                    f"<i>{filtered} additional finding(s) were tested "
                    f"and dropped by filters (unconfirmed out-of-band "
                    f"probes, LLM false positives) before publication. "
                    f"See Appendix 7 for the full list.</i>"
                )
            story.append(Paragraph(filtered_note, s["Body"]))
            story.append(Spacer(1, 6))

        story.append(Spacer(1, 8))

        raw_count = getattr(
            self.summary, "raw_findings_count", 0,
        ) or self.summary.total_findings

        counts = Counter(
            reconcile_severity(f) for f in self.summary.findings
        )
        tile_w = 40 * mm
        tiles = [
            ("Raw findings", raw_count, NAVY),
            ("Confirmed", confirmed, SEV_COLORS["HIGH"]),
            ("Critical",
             counts.get("CRITICAL", 0),
             SEV_COLORS["CRITICAL"]),
            ("High",
             counts.get("HIGH", 0),
             SEV_COLORS["HIGH"]),
        ]
        row = Table(
            [[KpiBox(l, v, c, tile_w) for l, v, c in tiles]],
            colWidths=[tile_w] * 4,
        )
        row.setStyle(TableStyle([
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(row)

        story.append(Spacer(1, 14))
        story.append(Paragraph(
            "Severity distribution", s["H2"],
        ))

        sev_counts = severity_counts_for(self.summary.findings)
        chart = SeverityBarChart(
            sev_counts, width=CW - 20, bar_height=14, gap=6,
        )
        story.append(Spacer(1, 4))
        story.append(chart)
        story.append(Spacer(1, 6))

        table_data = [["Severity", "Count"]]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            table_data.append(
                [_display_sev(sev), str(sev_counts.get(sev, 0))]
            )
        tbl = Table(table_data, colWidths=[80, 60])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ]))
        story.append(tbl)
        return story

    def _scope(self):
        s = self.styles
        story = [
            ColoredHeader("2. Scope & Methodology"),
            Spacer(1, 10),
        ]

        engine = html_mod.escape(
            public_engine_label(self.summary.llm_provider)
        )

        auth_path = getattr(
            self.summary, "auth_config_path", "",
        ) or ""
        pages_requiring = int(
            getattr(self.summary, "pages_requiring_auth", 0) or 0
        )
        authenticated = bool(
            getattr(self.summary, "authenticated", False)
        )

        scope_lines = [
            f"<b>Target:</b> "
            f"{html_mod.escape(self.summary.target)}",
            "<b>Scope:</b> hostname + port",
            f"<b>Pages scanned:</b> "
            f"{self.summary.pages_scanned}",
            f"<b>Unique findings:</b> "
            f"{self.summary.total_findings}",
        ]

        if authenticated and auth_path:
            scope_lines.insert(
                1,
                f"<b>Authenticated:</b> yes "
                f"(config: "
                f"{html_mod.escape(Path(auth_path).name)})",
            )
        else:
            # An anonymous crawl is not a complete assessment. State it
            # unconditionally: the previous version only said so when the
            # crawler happened to count a login redirect, which is rare
            # (DVWA, for example, serves the anonymous index without
            # redirecting, and the report then looked like a clean bill
            # of health for an app whose vulnerable modules are all
            # behind the login).
            anon = (
                "<b>Scan mode:</b> anonymous — no credentials were "
                "configured, so login-protected pages were not crawled "
                "or tested."
            )
            if pages_requiring > 0:
                anon += (
                    f" {pages_requiring} login-protected page(s) were "
                    f"observed and skipped."
                )
            scope_lines.insert(1, anon)

        stack_summary = str(getattr(
            self.summary, "tech_stack_summary", "",
        ) or "").strip()
        if stack_summary and stack_summary != "unknown":
            stack_langs = list(getattr(
                self.summary, "tech_stack_languages", [],
            ) or [])
            stack_fws = list(getattr(
                self.summary, "tech_stack_frameworks", [],
            ) or [])
            stack_cms = str(getattr(
                self.summary, "tech_stack_cms", "",
            ) or "").strip()

            stack_parts: list[str] = []
            if stack_langs:
                stack_parts.append(
                    f"<b>Languages:</b> "
                    f"{html_mod.escape(', '.join(stack_langs[:4]))}"
                )
            if stack_fws:
                stack_parts.append(
                    f"<b>Frameworks:</b> "
                    f"{html_mod.escape(', '.join(stack_fws[:4]))}"
                )
            if stack_cms:
                stack_parts.append(
                    f"<b>CMS:</b> "
                    f"{html_mod.escape(stack_cms)}"
                )
            if stack_parts:
                scope_lines.append(" · ".join(stack_parts))

        waf_probed = bool(getattr(
            self.summary, "waf_probed", False,
        ))
        waf_detected = bool(getattr(
            self.summary, "waf_detected", False,
        ))
        waf_name = str(getattr(
            self.summary, "waf_name", "",
        ) or "")

        if waf_probed and waf_detected:
            scope_lines.append(
                f"<b>WAF:</b> detected "
                f"({html_mod.escape(waf_name)}) — evasion "
                f"payloads applied"
            )
        elif waf_probed:
            scope_lines.append(
                "<b>WAF:</b> none detected — evasion payloads "
                "skipped"
            )
        else:
            scope_lines.append(
                "<b>WAF:</b> not probed (evasion disabled in "
                "config)"
            )

        for line in scope_lines:
            story.append(Paragraph(line, s["Body"]))
        story.append(Spacer(1, 10))

        status = _runner_status(self.summary)

        def _mark(ok: bool) -> str:
            return "enabled" if ok else "unavailable"

        oob_label = _OOB_STATE_LABEL.get(
            status["oob_state"], _mark(status["oob"]),
        )
        if status["oob_confirmed"] or status["oob_dns_only"]:
            oob_label += (
                f" ({status['oob_confirmed']} confirmed"
                + (f", {status['oob_dns_only']} dns-only"
                   if status["oob_dns_only"] else "")
                + ")"
            )

        story.append(Paragraph(
            f"<b>Components:</b> "
            f"browser {_mark(status['browser'])} · "
            f"XHR replay {_mark(status['xhr'])} · "
            f"API walkers {_mark(status['api'])} · "
            f"library fingerprint {_mark(status['library'])} · "
            f"OOB collaborator {oob_label}",
            s["Body"],
        ))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Dynamic Testing", s["H2"]))
        story.append(Paragraph(
            "Payload-based detection across forms, query "
            "parameters, and URL fragments: SQL injection (error, "
            "boolean, and time-based), reflected and DOM-based "
            "cross-site scripting, command injection (RCE), local "
            "file inclusion (LFI), server-side request forgery "
            "(SSRF), XML external entity injection (XXE), open "
            "redirects, and authentication bypass through login "
            "SQL injection.",
            s["Body"],
        ))

        story.append(Paragraph("API Testing", s["H2"]))
        story.append(Paragraph(
            "OpenAPI / Swagger specifications are discovered at "
            "well-known paths and enumerated: every endpoint is "
            "tested against path, query, and JSON-body parameters, "
            "and ID-like parameters are iterated for IDOR. "
            "GraphQL endpoints are introspected, every query and "
            "mutation is enumerated, string arguments are "
            "injected, ID arguments are iterated for IDOR, and "
            "batching and deep-nesting attacks are tested.",
            s["Body"],
        ))

        story.append(Paragraph("Response-Level Checks", s["H2"]))
        story.append(Paragraph(
            "Inspection of every crawled response for "
            "configuration weaknesses: missing security headers "
            "(Content-Security-Policy, Strict-Transport-Security, "
            "X-Frame-Options, X-Content-Type-Options, "
            "Referrer-Policy, Permissions-Policy), cookie flag "
            "omissions (Secure, HttpOnly, SameSite), missing "
            "CSRF tokens on state-changing forms, clear-text "
            "password submission, directory listing, backup file "
            "exposure, server version disclosure, and information "
            "leakage through error pages and stack traces.",
            s["Body"],
        ))

        story.append(Paragraph(
            "Client-Side Dependency Analysis", s["H2"],
        ))
        story.append(Paragraph(
            "Third-party JavaScript and CSS libraries loaded by "
            "the application are fingerprinted by filename and "
            "content banner, then cross-referenced against OSV, "
            "Retire.js, and the NVD for known vulnerabilities.",
            s["Body"],
        ))

        any_oob = any(
            (getattr(f, "oob_interactions", []) or [])
            for f in self.summary.findings
        )
        if any_oob:
            story.append(Paragraph(
                "Out-of-Band Testing", s["H2"],
            ))
            story.append(Paragraph(
                "Blind vulnerabilities are confirmed via a callback "
                "from the target to a collaborator server. Payloads "
                "for blind SSRF, blind XXE, blind SQL injection, "
                "blind command injection, and Log4Shell embed a "
                "unique correlation ID. A callback carrying that ID "
                "is definitive proof of server-side execution. "
                "Confirmed findings appear below with the callback "
                "evidence.",
                s["Body"],
            ))

        story.append(Paragraph("Analysis", s["H2"]))
        story.append(Paragraph(
            f"Findings were classified by the {engine} stage. "
            f"Confirmed findings receive impact and remediation "
            f"text where applicable.",
            s["Body"],
        ))
        return story

    def _summary_section(self):
        s = self.styles
        findings = self._sorted_findings()
        story = [
            ColoredHeader("3. Findings Summary"),
            Spacer(1, 10),
        ]
        story.append(Paragraph(
            f"Unique findings: {len(findings)}", s["Body"],
        ))
        filtered = int(getattr(
            self.summary, "filtered_findings_count", 0,
        ) or 0)
        if filtered > 0:
            story.append(Paragraph(
                f"Filtered findings (not shown here): {filtered} — "
                f"see Appendix 7.",
                s["Body"],
            ))
        story.append(Spacer(1, 6))
        if not findings:
            story.append(Paragraph(
                "No vulnerabilities confirmed.", s["Body"],
            ))
            return story
        rows = [
            ["#", "Finding", "Location", "Severity", "CVSS", "CWE"]
        ]
        for i, f in enumerate(findings, 1):
            rows.append([
                str(i),
                _display_rule(f.rule_id),
                _resolve_location(f),
                _display_sev(reconcile_severity(f)),
                cvss_display(f),
                f.cwe[0] if f.cwe else "-",
            ])
        tbl = Table(
            rows, colWidths=[20, 180, 130, 60, 40, 60],
            repeatRows=1,
        )
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
        for i, f in enumerate(findings, 1):
            sev = reconcile_severity(f)
            style.append((
                "BACKGROUND", (3, i), (3, i),
                SEV_COLORS.get(sev, SEV_COLORS["UNKNOWN"]),
            ))
            style.append((
                "TEXTCOLOR", (3, i), (3, i),
                SEV_TEXT.get(sev, colors.white),
            ))
            style.append(("ALIGN", (3, i), (4, i), "CENTER"))
        tbl.setStyle(TableStyle(style))
        story.append(tbl)
        return story

    def _detailed(self):
        s = self.styles
        findings = self._sorted_findings()
        story = [
            ColoredHeader("4. Detailed Findings"),
            Spacer(1, 8),
        ]
        for i, f in enumerate(findings, 1):
            story.extend(self._render(i, f))
        return story

    def _render(self, idx, f):
        s = self.styles
        sev = reconcile_severity(f)
        sev_color = SEV_COLORS.get(
            sev, SEV_COLORS["UNKNOWN"],
        )
        sev_text = SEV_TEXT.get(sev, colors.white)

        blocks = []

        blocks.append(HRFlowable(
            width="100%", thickness=3, color=sev_color,
            spaceBefore=0, spaceAfter=8,
        ))

        header = Table(
            [[Paragraph(
                f"<b>4.{idx}</b> "
                f"{html_mod.escape(_display_rule(f.rule_id))}",
                ParagraphStyle(
                    f"h{idx}", fontName="Helvetica-Bold",
                    fontSize=11, textColor=colors.white,
                ),
            ),
              Paragraph(
                  f"<b>{_display_sev(sev).upper()}</b>",
                  ParagraphStyle(
                      f"s{idx}", fontName="Helvetica-Bold",
                      fontSize=10, textColor=sev_text,
                      alignment=2,
                  ),
              )]],
            colWidths=[CW - 90, 90],
        )
        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), NAVY),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        blocks.append(header)
        blocks.append(Spacer(1, 8))

        cwe = ", ".join(f.cwe) if f.cwe else "-"

        conf = (
            f"{f.confidence_score}%"
            if f.confidence_score
            else (f.confidence or "-")
        )
        conf = clean_text(conf)

        meta_rows = [
            [Paragraph(
                f"<b>CWE:</b> {html_mod.escape(cwe)}",
                s["Small"],
            ),
             Paragraph(
                 f"<b>CVSS:</b> {html_mod.escape(cvss_display(f))}",
                 s["Small"],
             )],
            [Paragraph(
                f"<b>OWASP:</b> "
                f"{html_mod.escape(_owasp_display(f))}",
                s["Small"],
            ),
             Paragraph(
                 f"<b>Confidence:</b> "
                 f"{html_mod.escape(conf)}",
                 s["Small"],
             )],
            [Paragraph(
                f"<b>Location:</b> "
                f"{html_mod.escape(_resolve_location(f))}",
                s["Small"],
            ),
             Paragraph("", s["Small"])],
        ]
        meta = Table(meta_rows, colWidths=[CW * 0.55, CW * 0.45])
        meta.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))

        story = [KeepTogether(blocks + [meta]), Spacer(1, 8)]

        if f.url:
            story.append(_section_rule())
            story.append(Paragraph("Primary URL", s["H2"]))
            story.append(Paragraph(
                html_mod.escape(str(f.url)), s["Body"],
            ))

        desc = clean_text(f.description or "")
        if desc:
            story.append(_section_rule())
            story.append(Paragraph("Evidence", s["H2"]))
            story.append(Paragraph(
                html_mod.escape(desc), s["Body"],
            ))

        # --- Payload ----------------------------------------------
        # The exact input that triggered the finding. Separated from
        # Evidence because Evidence is narrative (what the scanner
        # saw) while Payload is the literal string a pentester needs
        # to paste into the target to reproduce.
        payload_text = (f.payload or "").strip()
        if payload_text:
            story.append(_section_rule())
            story.append(Paragraph("Payload", s["H2"]))
            story.append(Paragraph(
                "The exact input that triggered this finding. "
                "Paste it into the location shown above to "
                "reproduce.",
                s["Small"],
            ))
            story.append(Spacer(1, 4))
            story.append(self._code_block(payload_text))

        # --- Reproduction steps -----------------------------------
        steps = list(getattr(f, "exploitation_steps", None) or [])
        if steps:
            story.append(_section_rule())
            story.append(Paragraph("Reproduction Steps", s["H2"]))
            for i, step in enumerate(steps, 1):
                safe = html_mod.escape(clean_text(str(step)))
                story.append(Paragraph(
                    f"<b>{i}.</b> {safe}", s["Body"],
                ))
                story.append(Spacer(1, 2))
            story.append(Spacer(1, 4))
            
        oob_interactions = (
            getattr(f, "oob_interactions", None) or []
        )
        if oob_interactions:
            story.append(_section_rule())
            story.append(Paragraph(
                "Out-of-Band Confirmation", s["H2"],
            ))
            oob_rows = [
                [
                    Paragraph(
                        "<b>Protocol</b>", s["Small"],
                    ),
                    Paragraph(
                        "<b>Source</b>", s["Small"],
                    ),
                    Paragraph(
                        "<b>Timestamp</b>", s["Small"],
                    ),
                ]
            ]
            for inter in oob_interactions:
                oob_rows.append([
                    Paragraph(
                        html_mod.escape(
                            str(inter.get("protocol") or "callback")
                            .upper()
                        ),
                        s["Small"],
                    ),
                    Paragraph(
                        html_mod.escape(
                            str(inter.get("remote_address")
                                or "unknown")
                        ),
                        s["Small"],
                    ),
                    Paragraph(
                        html_mod.escape(
                            str(inter.get("timestamp")
                                or "unknown")
                        ),
                        s["Small"],
                    ),
                ])
            oob_tbl = Table(
                oob_rows, colWidths=[60, CW * 0.45, CW * 0.45 - 60],
            )
            oob_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), OOB_BORDER),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), OOB_BG),
                ("BOX", (0, 0), (-1, -1), 0.5, OOB_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(oob_tbl)
            story.append(Spacer(1, 6))
            for inter in oob_interactions:
                raw = str(inter.get("raw") or "").strip()
                if not raw:
                    continue
                story.append(Paragraph(
                    "<font name='Courier' size='7'>"
                    + html_mod.escape(raw[:300])
                    + "</font>",
                    s["Small"],
                ))

        if getattr(f, "poc_screenshot", None):
            img = _render_screenshot(f.poc_screenshot, CW - 40)
            if img is not None:
                story.append(_section_rule())
                story.append(Paragraph(
                    "Proof of Concept", s["H2"],
                ))
                img_box = Table([[img]], colWidths=[CW])
                img_box.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1),
                     colors.HexColor("#F5F6F8")),
                    ("BOX", (0, 0), (-1, -1), 0.5, GRAY_LINE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, -1), 12),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ]))
                story.append(img_box)
                story.append(Spacer(1, 10))

        impact = clean_text(f.impact or "")
        if impact:
            story.append(_section_rule())
            story.append(Paragraph("Impact", s["H2"]))
            story.append(Paragraph(
                html_mod.escape(impact), s["Body"],
            ))

        mit = clean_text(f.mitigation or "")
        if not mit:
            mit = _fallback_mitigation(f)
        story.append(_section_rule())
        story.append(Paragraph("Remediation", s["H2"]))
        rem = Table(
            [[Paragraph(html_mod.escape(mit), s["Body"])]],
            colWidths=[CW],
        )
        rem.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#ecfdf5")),
            ("BOX", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#22c55e")),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(rem)

        if getattr(f, "references", None):
            story.append(_section_rule())
            story.append(Paragraph("References", s["H2"]))
            for ref in f.references:
                if not ref:
                    continue
                story.append(Paragraph(
                    "- " + _safe_link(str(ref)), s["Small"],
                ))

        return story

    # FIX: _code_block was referenced by _render() but never
    # defined. Renders a monospaced, wrap-aware code/payload block
    # using the "Code" paragraph style declared in _styles().
    # Without this method, any finding that carries a payload
    # (every OOB-confirmed blind finding, every injector hit)
    # crashed the PDF export with AttributeError.
    def _code_block(self, code, max_chars=4000):
        """Render a monospaced code/payload block.

        Wraps long lines, escapes HTML, and replaces runs of
        spaces with non-breaking spaces so ReportLab preserves
        indentation.
        """
        if not code:
            return Spacer(1, 0)
        if len(code) > max_chars:
            code = code[:max_chars] + "\n... [truncated]"
        code = code.replace("\r\n", "\n").replace("\r", "\n")
        code = "".join(
            c if c == "\n" or c >= " " else " " for c in code
        )
        MAX_LINE = 120
        wrapped = []
        for line in code.split("\n"):
            if len(line) <= MAX_LINE:
                wrapped.append(line)
            else:
                indent = len(line) - len(line.lstrip())
                prefix = " " * min(indent, 8)
                wrapped.extend(textwrap.wrap(
                    line, width=MAX_LINE, break_long_words=True,
                    break_on_hyphens=False,
                    subsequent_indent=prefix,
                ) or [""])
        safe = html_mod.escape("\n".join(wrapped))
        rendered = "<br/>".join(
            (
                l.replace(" ", "&nbsp;")
                 .replace("\t", "&nbsp;" * 4)
                if l.strip() else "&nbsp;"
            )
            for l in safe.split("\n")
        )

        block = Table(
            [[Paragraph(rendered, self.styles["Code"])]],
            colWidths=[CW],
        )
        block.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#FAFAFA")),
            ("BOX", (0, 0), (-1, -1), 0.4, GRAY_LINE),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        return block

    def _recommendations(self):
        s = self.styles
        story = [
            CondPageBreak(140),
            ColoredHeader("5. Recommendations"),
            Spacer(1, 10),
        ]
        counts = Counter(
            reconcile_severity(f) for f in self.summary.findings
        )
        recs = []
        if counts["CRITICAL"]:
            recs.append(
                f"{counts['CRITICAL']} CRITICAL finding(s) "
                "require immediate remediation."
            )
        if counts["HIGH"]:
            recs.append(
                f"{counts['HIGH']} HIGH finding(s) should be "
                "remediated within 7 days."
            )
        if counts["MEDIUM"]:
            recs.append(
                f"{counts['MEDIUM']} MEDIUM finding(s) should be "
                "scheduled for the next sprint."
            )
        if counts["LOW"]:
            recs.append(
                f"{counts['LOW']} LOW finding(s) should be "
                "tracked in routine maintenance."
            )
        recs.extend([
            "Adopt a Web Application Firewall for defense in "
            "depth.",
            "Integrate automated scanning into CI/CD.",
            "Retest remediated findings.",
        ])
        for r in recs:
            story.append(Paragraph(
                f"- {html_mod.escape(r)}", s["Body"],
            ))
        return story

    def _appendix(self):
        s = self.styles
        story = [
            CondPageBreak(200),
            ColoredHeader("6. Appendix: Scan Metadata"),
            Spacer(1, 10),
        ]
        status = _runner_status(self.summary)
        oob_meta = _OOB_STATE_LABEL.get(
            status["oob_state"], status["oob_state"] or "-",
        )
        if status["oob_confirmed"] or status["oob_dns_only"]:
            oob_meta += (
                f" — {status['oob_confirmed']} confirmed, "
                f"{status['oob_dns_only']} dns-only"
            )

        rows = [
            ("Target", self.summary.target),
            ("Scan Date", self.summary.scan_date),
            (
                "Scan Mode",
                "authenticated"
                if getattr(self.summary, "authenticated", False)
                else "anonymous (no credentials configured)",
            ),
            ("Pages Scanned", str(self.summary.pages_scanned)),
            ("Unique Findings",
             str(self.summary.total_findings)),
            ("OOB Collaborator", oob_meta),
            ("Analysis",
             public_engine_label(self.summary.llm_provider)),
            ("Report", "Security Assessment"),
        ]
        for k, v in rows:
            t = Table(
                [[Paragraph(
                    f"<b>{html_mod.escape(k)}:</b>", s["Body"],
                ),
                  Paragraph(
                      html_mod.escape(str(v)), s["Body"],
                  )]],
                colWidths=[140, CW - 140],
            )
            t.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(t)
        return story

    # ------------------------------------------------------------------
    # Filtered findings appendix.
    #
    # Uses `_original_severity` when present so blind SQLi probes show
    # as CRITICAL and blind SSRF probes show as HIGH — the classes
    # that were tested — with the filter reason making clear they
    # were not confirmed. Falls back to reconciled severity for
    # older findings.
    #
    # The " / " separator replaces "·" because the middle-dot
    # character does not render in Helvetica's base encoding under
    # ReportLab and shows as a bare hyphen.
    # ------------------------------------------------------------------
    def _filtered_appendix(self):
        s = self.styles
        filtered = list(self.summary.filtered_findings or [])

        reason_labels = {
            "oob-no-callback":
                "out-of-band probes that received no callback",
            "oob-dns-only":
                "out-of-band probes that produced a DNS lookup only",
            "oob-not-polled":
                "out-of-band probes that were never polled",
            "llm-false-positive": "LLM false positives",
            "duplicate": "duplicates",
            "unreachable": "unreachable code",
            "sca-unused": "unused dependencies",
        }
        reasons_present = sorted({
            f.filter_reason or "unspecified" for f in filtered
        })
        reason_phrase = ", ".join(
            reason_labels.get(r, r) for r in reasons_present
        ) or "the active filters"

        story = [
            CondPageBreak(160),
            ColoredHeader("7. Appendix: Filtered Findings"),
            Spacer(1, 10),
            Paragraph(
                f"{len(filtered)} finding(s) were excluded from the main "
                f"report: {reason_phrase}. "
                + (
                    "They are unconfirmed and are included in scan threshold "
                    "accounting. They are listed here for traceability."
                    if is_honest() else
                    "They are listed here for traceability only and do not "
                    "count against the scan threshold."
                ),
                s["Body"],
            ),
            Spacer(1, 4),
            Paragraph(
                "<i>Grouped by finding class. Severity is the class's "
                "declared severity, not a confirmation. One row per probe "
                "is available in the JSON export "
                "(<b>filtered_findings</b>).</i>",
                s["Small"],
            ),
            Spacer(1, 8),
        ]

        if not filtered:
            return story

        reason_counts: Counter = Counter()
        for f in filtered:
            reason_counts[f.filter_reason or "unspecified"] += 1

        data = [["Reason", "Count"]]
        for reason, count in reason_counts.most_common():
            data.append([reason, str(count)])
        tbl = Table(data, colWidths=[240, 60])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 12))

        def _loc(f, max_len: int = 44) -> str:
            loc = f.url or ""
            if loc.startswith(("http://", "https://")):
                rest = loc.split("://", 1)[1]
                host, _, path = rest.partition("/")
                loc = host + "/" + path
            if f.field_name:
                loc = f"{loc} / {f.field_name}"
            if not loc:
                return "-"
            return loc if len(loc) <= max_len else loc[:max_len - 3] + "..."

        # Group by (rule, reason, severity). 170 one-row entries for
        # five probe classes is noise, not traceability: the reader
        # needs the shape of what was tested, not 170 copies of it.
        groups = {}
        for f in filtered:
            sev = (
                getattr(f, "_original_severity", None)
                or reconcile_severity(f)
            )
            sev = (sev or "UNKNOWN").upper()
            reason = f.filter_reason or "unspecified"
            key = (f.rule_id or "", reason, sev)
            entry = groups.get(key)
            if entry is None:
                entry = {
                    "label": _display_rule(f.rule_id),
                    "sev": sev,
                    "reason": reason,
                    "count": 0,
                    "locs": [],
                    "extra": 0,
                }
                groups[key] = entry
            entry["count"] += 1
            loc = _loc(f)
            if loc not in entry["locs"]:
                if len(entry["locs"]) < 3:
                    entry["locs"].append(loc)
                else:
                    entry["extra"] += 1

        sev_order = {
            "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
            "LOW": 3, "INFO": 4, "UNKNOWN": 5,
        }
        grouped = sorted(
            groups.values(),
            key=lambda g: (
                sev_order.get(g["sev"], 5), -g["count"], g["label"],
            ),
        )

        MAX_GROUPS = 25
        rows = [[
            "Finding class", "Sev", "Count", "Filter",
            "Example locations",
        ]]
        for g in grouped[:MAX_GROUPS]:
            locs = "<br/>".join(
                html_mod.escape(l) for l in g["locs"]
            )
            if g["extra"]:
                locs += f"<br/>+{g['extra']} more"
            rows.append([
                Paragraph(html_mod.escape(g["label"]), s["Small"]),
                Paragraph(f"<b>{g['sev']}</b>", s["Small"]),
                Paragraph(str(g["count"]), s["Small"]),
                Paragraph(html_mod.escape(g["reason"]), s["Small"]),
                Paragraph(locs or "-", s["Small"]),
            ])

        tbl = Table(
            rows,
            colWidths=[CW - 340, 42, 34, 96, 168],
            repeatRows=1,
        )
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ALIGN", (1, 0), (2, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(tbl)

        if len(grouped) > MAX_GROUPS:
            story.append(Spacer(1, 6))
            story.append(Paragraph(
                f"... and {len(grouped) - MAX_GROUPS} more finding "
                f"class(es) omitted. The JSON export lists all "
                f"{len(filtered)} filtered finding(s).",
                s["Small"],
            ))

        return story