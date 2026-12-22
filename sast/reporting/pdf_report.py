"""SAST PDF report.

Layout, styles, and the cover flowable are unchanged from the
prior version. This revision adds:

  * Severity distribution bar chart in the executive summary.
  * Clickable reference URLs in each finding.
  * Clickable Table-of-Contents anchors.
  * Render-time label stripping as a belt-and-braces guard
    against a cached LLM response that predates the storage-time
    cleaner in ``LLMAnalyzer._clean_for_storage``.
  * Render-time patch validation so a stale cache cannot leak a
    broken patch into the PDF.
  * Runners status line showing which engines actually ran.
  * Filtered-findings appendix section listing what was dropped
    by the baseline, suppressions, dedup, and other filters.
"""
from __future__ import annotations

import html as html_mod
import textwrap
from collections import Counter
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, CondPageBreak, HRFlowable, Flowable, KeepTogether,
)
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.lib.units import mm

from core.models import Finding, ScanSummary
from core.enums import Verdict, FindingSource
from shared.report_utils import public_engine_label
from shared.text_utils import (
    clean_code, clean_text, strip_section_labels,
)
from shared.patch_validator import validate_patch
from shared.file_utils import detect_language
from shared.severity import cvss_for, reconcile_severity

# Backwards-compatible helpers kept for older tests/callers.
_cvss_for = cvss_for
_reconcile_severity = reconcile_severity
_OWASP_2017_TO_2021 = {
    "A01:2017": "A03:2021", "A02:2017": "A07:2021",
    "A03:2017": "A02:2021", "A04:2017": "A05:2021",
    "A05:2017": "A01:2021", "A06:2017": "A05:2021",
    "A07:2017": "A03:2021", "A08:2017": "A08:2021",
    "A09:2017": "A06:2021", "A10:2017": "A09:2021",
}


def _normalize_owasp(values):
    if not values:
        return []
    if isinstance(values, str):
        values = [values]
    mapped = [_OWASP_2017_TO_2021.get(str(v), str(v)) for v in values]
    modern = [v for v in mapped if ":2021" in v]
    return list(dict.fromkeys(modern or mapped))

from shared.reporting.charts import SeverityBarChart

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
VERDICT_COLORS = {
    "TRUE_POSITIVE": colors.HexColor("#C0392B"),
    "FALSE_POSITIVE": colors.HexColor("#27AE60"),
    "UNCERTAIN": colors.HexColor("#E67E22"),
    "ERROR": colors.HexColor("#7F8C8D"),
}

OWASP_NAMES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
    "A01:2017": "Injection",
    "A02:2017": "Broken Authentication",
    "A03:2017": "Sensitive Data Exposure",
    "A04:2017": "XML External Entities",
    "A05:2017": "Broken Access Control",
    "A06:2017": "Security Misconfiguration",
    "A07:2017": "Cross-Site Scripting",
    "A08:2017": "Insecure Deserialization",
    "A09:2017": "Using Components with Known Vulnerabilities",
    "A10:2017": "Insufficient Logging and Monitoring",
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
# Placeholder company filter
# ====================================================================
_PLACEHOLDER_COMPANIES = {
    "your organization", "your company", "your org",
    "company name", "organization", "organization name",
    "acme", "acme corp", "acme corporation", "acme inc",
    "example inc", "example ltd", "example corp",
    "example company", "test company", "n/a", "-", "none",
}


def _is_usable_company(value: str) -> bool:
    if not value:
        return False
    v = value.strip()
    if not v:
        return False
    return v.lower() not in _PLACEHOLDER_COMPANIES


# ====================================================================
# Display helpers
# ====================================================================
def _display_sev(sev):
    return (sev or "UNKNOWN").capitalize()


def _display_verdict(v):
    if not v:
        return "Unknown"
    return v.replace("_", " ").title()


def _display_source(source):
    return {
        FindingSource.SAST.value: "SAST",
        FindingSource.SCA.value: "SCA",
        FindingSource.SECRET.value: "SECRET",
        FindingSource.DAST.value: "DAST",
    }.get(source, "FINDING")


def _display_rule(rule_id):
    if not rule_id:
        return "Finding"
    name = str(rule_id)
    for prefix in ("SCA:", "SECRET:", "SAST:"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    if "." in name:
        last = name.rsplit(".", 1)[-1]
        if last:
            name = last
    return name.replace("_", " ").replace("-", " ").strip() or rule_id


def _owasp_display(f):
    if not f.owasp:
        return "-"
    key = f.owasp[0]
    name = OWASP_NAMES.get(key)
    return f"{key} - {name}" if name else key


def _resolve_location(f):
    if f.file_path:
        name = Path(f.file_path).name
        return f"{name}:{f.start_line or 0}"
    return "-"


def _section_rule() -> HRFlowable:
    return HRFlowable(
        width="100%", thickness=0.3, color=GRAY_LINE,
        spaceBefore=4, spaceAfter=6,
    )


def _safe_text(value: str) -> str:
    """Strip labels and LaTeX at render time.

    Storage-time cleaning runs in the LLM analyzer, but a cached
    response written by an older build can still carry a label or
    LaTeX fragment. Running the cleaner here costs microseconds and
    guarantees the PDF never shows one.
    """
    if not value:
        return ""
    return clean_text(str(value))


def _safe_link(url: str, max_len: int = 90) -> str:
    """Return ``<link>`` markup for a URL. Truncates long URLs.

    Escapes the URL so a query string with ``&`` does not break
    the XML parser inside ReportLab's Paragraph.
    """
    if not url:
        return ""
    display = url if len(url) <= max_len else url[: max_len - 3] + "..."
    safe_url = html_mod.escape(url, quote=True)
    safe_display = html_mod.escape(display)
    return f'<link href="{safe_url}">{safe_display}</link>'


def _runner_status(summary: ScanSummary) -> tuple[bool, bool, bool]:
    """Infer which runners produced results.

    A runner is considered "not used" when its unavailability was
    recorded as a warning. The warnings text is the only signal
    available on the summary without adding a dedicated field.
    """
    warnings_text = " ".join(summary.warnings or []).lower()
    sast_ok = "semgrep unavailable" not in warnings_text
    sca_ok = "trivy unavailable" not in warnings_text
    secrets_ok = "gitleaks unavailable" not in warnings_text
    return sast_ok, sca_ok, secrets_ok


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


def _title_lines(title: str) -> list[str]:
    words = (title or "").split()
    if not words:
        return ["Static Application", "Security Report"]
    mid = (len(words) + 1) // 2
    return [" ".join(words[:mid]), " ".join(words[mid:])]


def _report_subtitle(title: str) -> str:
    low = (title or "").lower()
    if "image" in low:
        return "Trivy vulnerability and secret analysis"
    if "composition" in low:
        return "Dependency vulnerability analysis"
    if "secret" in low:
        return "Credential and secret detection"
    return "Source code, dependencies, and secrets analysis"


class CoverPage(Flowable):
    def __init__(
        self, summary, target_short, counts,
        company="", title_lines=None, subtitle="",
    ):
        super().__init__()
        self.summary = summary
        self.target_short = target_short
        self.counts = counts or {}
        self.company = company or ""
        self.title_lines = title_lines or ["Static Application", "Security Report"]
        self.subtitle = subtitle or "Source code, dependencies, and secrets analysis"

    def wrap(self, aw, ah):
        return aw, ah

    def draw(self):
        c = self.canv
        c.saveState()
        try:
            self._draw_background(c)
            self._draw_logo(c)
            self._draw_meta(c)
            self._draw_at_a_glance(c)
            self._draw_footer(c)
        finally:
            c.restoreState()

    def _draw_background(self, c):
        c.setFillColor(COVER_TOP)
        c.rect(0, PAGE_H * 0.45, PAGE_W, PAGE_H * 0.55,
               stroke=0, fill=1)
        c.setFillColor(COVER_BOTTOM)
        c.rect(0, 0, PAGE_W, PAGE_H * 0.45, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, PAGE_H * 0.45 - 4, PAGE_W, 4, stroke=0, fill=1)

    def _draw_logo(self, c):
        try:
            from shared.logo_draw import draw_fusen_logo
            draw_fusen_logo(c, MARGIN, PAGE_H - 105, size=32)
        except Exception:
            pass

    def _draw_meta(self, c):
        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica-Bold", 9)
        c.drawString(MARGIN, PAGE_H - 130,
                     "CONFIDENTIAL SECURITY DOCUMENT")

        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 38)
        for i, line in enumerate(self.title_lines[:2]):
            c.drawString(MARGIN, PAGE_H - 185 - (i * 43), line)

        c.setFillColor(ACCENT)
        c.rect(MARGIN, PAGE_H - 246, 170, 3, stroke=0, fill=1)

        c.setFillColor(COVER_MUTED)
        c.setFont("Helvetica", 13)
        c.drawString(
            MARGIN, PAGE_H - 268,
            self.subtitle,
        )

        rows = [
            ("TARGET", self.summary.target),
            ("SCAN DATE", self.summary.scan_date),
            ("FILES SCANNED",
             str(getattr(self.summary, "files_scanned", 0))),
            ("ANALYSIS",
             public_engine_label(self.summary.llm_provider)),
        ]
        if _is_usable_company(self.company):
            rows.insert(0, ("PREPARED FOR", self.company.strip()))

        accent_y = PAGE_H * 0.45 - 4
        start_y_max = PAGE_H - 288
        end_y_min = accent_y + 20
        available = start_y_max - end_y_min
        n = len(rows)
        row_h = min(36.0, available / max(n, 1))
        label_offset = row_h * 0.40
        value_offset = row_h - label_offset

        y = start_y_max
        for label, value in rows:
            c.setFillColor(COVER_LABEL)
            c.setFont("Helvetica-Bold", 8)
            c.drawString(MARGIN, y, label)
            y -= label_offset

            c.setFillColor(colors.white)
            c.setFont("Helvetica-Bold", 12)
            text = str(value or "")
            if len(text) > 64:
                text = text[:63] + "..."
            c.drawString(MARGIN, y, text)
            y -= value_offset

    def _draw_at_a_glance(self, c):
        box_w = 320
        box_h = 150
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

        filtered = int(self.counts.get("filtered", 0) or 0)
        if filtered > 0:
            c.drawString(
                x + 18, y + box_h - 84,
                f"{filtered} FILTERED (BASELINE / SUPPRESSED)",
            )

        rows = [
            ("Confirmed", "true_positive"),
            ("False positives", "false_positive"),
            ("Uncertain", "uncertain"),
        ]
        row_y = y + box_h - 100 if filtered > 0 else y + box_h - 95
        for label, key in rows:
            c.setFillColor(COVER_MUTED)
            c.setFont("Helvetica-Bold", 11)
            c.drawString(
                x + 18, row_y,
                f"{self.counts.get(key, 0)} {label}",
            )
            row_y -= 18

    def _draw_footer(self, c):
        c.setFillColor(COVER_LABEL)
        c.setFont("Helvetica-Oblique", 8.5)
        c.drawCentredString(
            PAGE_W / 2, 40,
            "This document contains confidential information. "
            "Distribution restricted.",
        )


class NumberedCanvas(pdfcanvas.Canvas):
    def __init__(self, *args, target: str = "", title: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved = []
        self._target = target
        self._title = title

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
        self.rect(MARGIN, band_y, band_w, band_h, stroke=0, fill=1)
        self.setStrokeColor(HEADER_RULE)
        self.setLineWidth(1.2)
        self.line(MARGIN, band_y, MARGIN + band_w, band_y)
        self.setFillColor(HEADER_TEXT)
        self.setFont("Helvetica-Bold", 9)
        self.drawString(
            MARGIN + 8, band_y + 7,
            self._title or "Static Application Security Testing Report",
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
    ensure("Code", fontName="Courier", fontSize=7.5, leading=10,
           textColor=colors.HexColor("#1B1B1B"),
           backColor=GRAY_BG, borderColor=GRAY_LINE, borderWidth=0.4,
           borderPadding=4, spaceBefore=4, spaceAfter=6)
    return styles


class SastReportGenerator:
    def __init__(self, summary, company="", author="", title="",
                 include_false_positives=False):
        self.summary = summary
        self.company = company
        self.author = author or "Fusen"
        self.title = title or (
            "Static Application Security Testing Report"
        )
        self.include_fp = include_false_positives
        self.styles = _styles()
        self._target_short = self._short_target(summary.target)

    @staticmethod
    def _short_target(target):
        return (
            target if len(target) <= 60
            else target[:59] + "..."
        )

    # ================================================================
    # Public entry
    # ================================================================
    def generate(self, output_path):
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(
            output_path, pagesize=A4,
            leftMargin=MARGIN, rightMargin=MARGIN,
            topMargin=TOP, bottomMargin=BOTTOM,
            title=self.title, author=self.author,
        )
        story = []
        story += self._cover()
        story += self._toc()
        story.append(PageBreak())
        story += self._executive_summary()
        story.append(PageBreak())
        story += self._methodology()
        story.append(PageBreak())
        story += self._detailed_findings()
        story += self._recommendations()
        story.append(PageBreak())
        story += self._appendix()

        # Filtered findings appendix is only rendered when there is
        # something to show.
        filtered = getattr(self.summary, "filtered_findings", None)
        if filtered:
            story.append(PageBreak())
            story += self._filtered_appendix()

        doc.build(
            story,
            canvasmaker=lambda *a, **kw: NumberedCanvas(
                *a, target=self._target_short, title=self.title, **kw,
            ),
        )
        return output_path

    # ================================================================
    # Cover
    # ================================================================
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
            CoverPage(
                self.summary, self._target_short, counts,
                company=self.company,
                title_lines=_title_lines(self.title),
                subtitle=_report_subtitle(self.title),
            ),
            PageBreak(),
        ]

    # ================================================================
    # Table of contents
    # ================================================================
    def _toc(self):
        s = self.styles
        story = [
            ColoredHeader("Table of Contents"),
            Spacer(1, 20),
        ]
        entries = [
            ("#sec-exec", "1. Executive Summary"),
            ("#sec-method", "2. Methodology"),
            ("#sec-detailed", "3. Detailed Findings"),
            ("#sec-recs", "4. Recommendations"),
            ("#sec-appendix", "5. Appendix: Scan Metadata"),
        ]
        if getattr(self.summary, "filtered_findings", None):
            entries.append(
                ("#sec-filtered", "6. Appendix: Filtered Findings")
            )

        for anchor, label in entries:
            p = Paragraph(
                f'<link href="{anchor}">{label}</link>',
                s["TOCEntry"],
            )
            story.append(p)
            story.append(HRFlowable(
                width="100%", thickness=0.4, color=GRAY_LINE,
                spaceBefore=2, spaceAfter=8,
            ))
        return story

    # ================================================================
    # Executive summary
    # ================================================================
    def _confirmed(self, pool):
        if self.include_fp:
            return pool
        return [f for f in pool if f.verdict in (Verdict.TRUE_POSITIVE.value, Verdict.UNCERTAIN.value)]  # NO_OLLAMA_REPORT_OUTPUT

    def _sorted_findings(self):
        return sorted(
            self._confirmed(list(self.summary.findings)),
            key=lambda f: (
                _SEVERITY_ORDER.get(reconcile_severity(f), 5),
                f.file_path or "",
                f.start_line or 0,
            ),
        )

    def _executive_summary(self):
        s = self.styles
        story = [
            Paragraph('<a name="sec-exec"/>', s["Body"]),
            ColoredHeader("1. Executive Summary"),
            Spacer(1, 10),
        ]

        confirmed = self.summary.verdict_counts.get(
            "TRUE_POSITIVE", 0,
        )
        raw = getattr(
            self.summary, "raw_findings_count", 0,
        ) or self.summary.total_findings
        filtered = int(getattr(
            self.summary, "filtered_findings_count", 0,
        ) or 0)

        if (getattr(self.summary, "scan_type", "") or "").lower() == "image":
            para = (
                f"A container image security assessment was performed "
                f"against <b>{html_mod.escape(self.summary.target)}</b> on "
                f"{html_mod.escape(self.summary.scan_date)} using Trivy "
                f"(vulnerabilities and embedded secrets). The scan produced "
                f"{raw} raw finding(s), of which {confirmed} were "
                f"confirmed as true positives."
            )
        else:
            para = (
                f"A security assessment was performed against "
                f"<b>{html_mod.escape(self.summary.target)}</b> on "
                f"{html_mod.escape(self.summary.scan_date)}. The "
                f"pipeline combines static source-code analysis, "
                f"dependency and secret detection, and AI-assisted "
                f"triage. The scanners produced {raw} raw finding(s), "
                f"of which {confirmed} were confirmed as true "
                f"positives."
            )
        if filtered:
            para += (
                f" An additional {filtered} finding(s) were "
                f"filtered by baseline, suppression, or dedup "
                f"rules; see Appendix 6."
            )
        story.append(Paragraph(para, s["Body"]))
        story.append(Spacer(1, 10))

        # --- Key metrics tiles ---
        story.append(Paragraph("Key metrics", s["H2"]))
        story.append(Spacer(1, 4))
        tile_w = 40 * mm
        tiles = [
            ("Raw findings", raw, NAVY),
            ("Confirmed", confirmed, SEV_COLORS["HIGH"]),
            ("False positives",
             self.summary.verdict_counts.get("FALSE_POSITIVE", 0),
             colors.HexColor("#27AE60")),
            ("Uncertain",
             self.summary.verdict_counts.get("UNCERTAIN", 0),
             SEV_COLORS["MEDIUM"]),
        ]
        row = Table(
            [[KpiBox(l, v, c, tile_w) for l, v, c in tiles]],
            colWidths=[tile_w] * 4,
        )
        row.setStyle(TableStyle([
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(row)
        story.append(Spacer(1, 14))

        # --- Severity distribution chart ---
        story.append(Paragraph(
            "Severity distribution", s["H2"],
        ))
        confirmed_findings = self._confirmed(
            list(self.summary.findings),
        )
        sev_counts: dict = {k: 0 for k in _SEVERITY_ORDER}
        for f in confirmed_findings:
            sev = reconcile_severity(f)
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        chart = SeverityBarChart(
            sev_counts, width=CW - 20, bar_height=14, gap=6,
        )
        story.append(Spacer(1, 4))
        story.append(chart)
        story.append(Spacer(1, 6))

        # Small numeric table below the chart for screen readers
        # and text-only extraction.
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

    # ================================================================
    # Methodology
    # ================================================================
    def _methodology(self):
        s = self.styles
        story = [
            Paragraph('<a name="sec-method"/>', s["Body"]),
            ColoredHeader("2. Methodology"),
            Spacer(1, 8),
        ]

        # --- Runners status line ---------------------------------
        sast_ok, sca_ok, secrets_ok = _runner_status(self.summary)

        def _mark(ok: bool) -> str:
            return "enabled" if ok else "unavailable"

        runner_line = (
            f"<b>Runners:</b> "
            f"static analysis ({_mark(sast_ok)}) · "
            f"dependency analysis ({_mark(sca_ok)}) · "
            f"secret detection ({_mark(secrets_ok)})"
        )
        story.append(Paragraph(runner_line, s["Body"]))
        story.append(Spacer(1, 6))

        story.append(Paragraph(
            "<b>Scope:</b> This report covers static source-code "
            "analysis, dependency vulnerability scanning, and secret "
            "detection. Findings are tagged by source (SAST / SCA / "
            "SECRET) in the detailed section.",
            s["Body"],
        ))
        story.append(Spacer(1, 6))

        for title, body in [
            ("Stage 1 — Static Analysis",
             "Source code is analyzed against a curated set of "
             "security rules. Each match is captured with file, "
             "line, rule ID, CWE, OWASP category, and severity."),
            ("Stage 2 — Dependency and Secret Analysis",
             "Third-party dependencies are checked against a live "
             "vulnerability database, and the codebase is scanned "
             "for hardcoded secrets, API keys, and credentials."),
            ("Stage 3 — AI-Assisted Triage",
             "Every finding is analyzed with surrounding code or "
             "dependency context. Each finding is classified as "
             "true positive, false positive, or uncertain."),
            ("Stage 4 — Code-Specific Remediation",
             "For confirmed true positives, a specific "
             "description, impact, and remediation are produced. "
             "Suggested patches that fail validation are "
             "suppressed."),
        ]:
            story.append(Paragraph(title, s["H2"]))
            story.append(Paragraph(body, s["Body"]))
        return story

    # ================================================================
    # Detailed findings
    # ================================================================
    def _detailed_findings(self):
        s = self.styles
        findings = self._sorted_findings()
        story = [
            Paragraph('<a name="sec-detailed"/>', s["Body"]),
            ColoredHeader("3. Detailed Findings"),
            Spacer(1, 8),
        ]
        if not findings:
            story.append(Paragraph(
                "No confirmed vulnerabilities to report.", s["Body"],
            ))
            return story
        story.append(Paragraph(
            f"Unique findings: {len(findings)}", s["Body"],
        ))
        story.append(Spacer(1, 6))
        for i, f in enumerate(findings, 1):
            if i > 1:
                story.append(CondPageBreak(300))
            story.extend(self._render_finding(i, f))
        return story

    def _render_finding(self, idx, f):
        s = self.styles
        sev_display = reconcile_severity(f)
        sev_color = SEV_COLORS.get(
            sev_display, SEV_COLORS["UNKNOWN"],
        )
        sev_text = SEV_TEXT.get(sev_display, colors.white)
        type_tag = _display_source(f.source)
        rule_name = _display_rule(f.rule_id)

        blocks = []
        blocks.append(HRFlowable(
            width="100%", thickness=3, color=sev_color,
            spaceBefore=0, spaceAfter=8,
        ))

        header = Table(
            [[
                Paragraph(
                    f"<b>{type_tag} #{idx}</b> "
                    f"<font size='8' color='#cbd5e1'>"
                    f"{html_mod.escape(rule_name)}</font>",
                    ParagraphStyle(
                        f"h{idx}", fontName="Helvetica-Bold",
                        fontSize=11, textColor=colors.white,
                    ),
                ),
                Paragraph(
                    f"<b>{_display_sev(sev_display).upper()}</b>",
                    ParagraphStyle(
                        f"s{idx}", fontName="Helvetica-Bold",
                        fontSize=10, textColor=sev_text,
                        alignment=2,
                    ),
                ),
            ]],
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
        loc = (
            f"{f.file_path}:{f.start_line or 0}"
            if f.file_path else "-"
        )
        meta_rows = [
            [Paragraph(f"<b>Type:</b> {type_tag}", s["Small"]),
             Paragraph(
                 f"<b>Location:</b> {html_mod.escape(loc)}",
                 s["Small"],
             )],
            [Paragraph(
                f"<b>CWE:</b> {html_mod.escape(cwe)}", s["Small"]),
             Paragraph(
                 f"<b>OWASP:</b> "
                 f"{html_mod.escape(_owasp_display(f))}",
                 s["Small"],
             )],
            [Paragraph(f"<b>CVSS:</b> {cvss_for(f)}", s["Small"]),
             Paragraph(
                 f"<b>Verdict:</b> "
                 f"{_display_verdict(f.verdict)}",
                 s["Small"],
             )],
            [Paragraph(
                f"<b>Confidence:</b> "
                f"{f.confidence or 'UNKNOWN'}",
                s["Small"],
             ),
             Paragraph("", s["Small"])],
        ]
        meta = Table(meta_rows, colWidths=[CW * 0.5, CW * 0.5])
        meta.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        blocks.append(meta)
        blocks.append(Spacer(1, 8))

        # --- Description (render-time cleaned) --------------------
        desc = _safe_text(f.description or "")
        if desc:
            blocks.append(_section_rule())
            blocks.append(Paragraph("Description", s["H2"]))
            blocks.append(Paragraph(
                html_mod.escape(desc), s["Body"],
            ))

        # --- Triage reasoning ------------------------------------
        reasoning = _safe_text(f.reasoning or "")
        if reasoning:
            blocks.append(_section_rule())
            blocks.append(Paragraph("Triage reasoning", s["H2"]))
            blocks.append(Paragraph(
                html_mod.escape(reasoning), s["Body"],
            ))

        # --- Impact ----------------------------------------------
        impact = _safe_text(f.impact or "")
        if impact:
            blocks.append(_section_rule())
            blocks.append(Paragraph("Impact", s["H2"]))
            blocks.append(Paragraph(
                html_mod.escape(impact), s["Body"],
            ))

        # --- Vulnerable code -------------------------------------
        if f.code_snippet:
            blocks.append(_section_rule())
            blocks.append(Paragraph("Vulnerable code", s["H2"]))
            snippet = clean_code(f.code_snippet)
            blocks.append(
                self._code_block(snippet, max_chars=4000)
            )

        # --- Remediation -----------------------------------------
        mit = _safe_text(f.mitigation or "")
        if mit:
            blocks.append(_section_rule())
            blocks.append(Paragraph("Remediation", s["H2"]))
            rem = Table(
                [[Paragraph(
                    html_mod.escape(mit), s["Body"],
                )]],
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
            blocks.append(rem)
            blocks.append(Spacer(1, 8))

        # --- Suggested patch (validated at render time) ----------
        patch = clean_code(f.code_patch or "")
        if patch:
            lang = detect_language(f.file_path or "")
            ok, reason = validate_patch(
                patch, language_hint=lang,
            )
            if ok:
                blocks.append(_section_rule())
                blocks.append(Paragraph(
                    "Suggested patch", s["H2"],
                ))
                blocks.append(
                    self._code_block(patch, max_chars=4000)
                )
            else:
                logger.debug(
                    "Render-time patch rejection for %s: %s",
                    f.rule_id, reason,
                )
                blocks.append(_section_rule())
                blocks.append(Paragraph(
                    "Suggested patch", s["H2"],
                ))
                blocks.append(Paragraph(
                    "[The LLM-suggested patch failed validation "
                    "and has been suppressed. Manual remediation "
                    "required.]",
                    s["Body"],
                ))

        # --- References (clickable) ------------------------------
        if f.references:
            blocks.append(_section_rule())
            blocks.append(Paragraph("References", s["H2"]))
            for r in f.references:
                if not r:
                    continue
                bullet = Paragraph(
                    f"- {_safe_link(str(r))}", s["Small"],
                )
                blocks.append(bullet)

        return blocks

    def _code_block(self, code, max_chars=4000):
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

    # ================================================================
    # Recommendations
    # ================================================================
    def _recommendations(self):
        s = self.styles
        story = [
            Paragraph('<a name="sec-recs"/>', s["Body"]),
            CondPageBreak(140),
            ColoredHeader("4. Recommendations"),
            Spacer(1, 10),
        ]
        confirmed = self._confirmed(list(self.summary.findings))
        counts = Counter(reconcile_severity(f) for f in confirmed)

        recs = []
        if counts["CRITICAL"]:
            recs.append(
                f"{counts['CRITICAL']} CRITICAL finding(s) require "
                "immediate remediation."
            )
        if counts["HIGH"]:
            recs.append(
                f"{counts['HIGH']} HIGH severity finding(s) should "
                "be remediated within 7 days."
            )
        if counts["MEDIUM"]:
            recs.append(
                f"{counts['MEDIUM']} MEDIUM finding(s) should be "
                "scheduled for the next sprint."
            )
        if counts["LOW"]:
            recs.append(
                f"{counts['LOW']} LOW finding(s) should be tracked "
                "in routine maintenance."
            )
        recs.extend([
            "Integrate automated scanning into the CI/CD pipeline.",
            "Retest remediated findings to verify fixes.",
        ])
        for r in recs:
            story.append(Paragraph(
                f"- {html_mod.escape(r)}", s["Body"],
            ))
        return story

    # ================================================================
    # Appendix — scan metadata
    # ================================================================
    def _appendix(self):
        s = self.styles
        story = [
            Paragraph('<a name="sec-appendix"/>', s["Body"]),
            CondPageBreak(200),
            ColoredHeader("5. Appendix: Scan Metadata"),
            Spacer(1, 10),
        ]

        sast_ok, sca_ok, secrets_ok = _runner_status(self.summary)
        rows = [
            ("Static analysis",
             "enabled" if sast_ok else "unavailable"),
            ("Dependency analysis",
             "enabled" if sca_ok else "unavailable"),
            ("Secret detection",
             "enabled" if secrets_ok else "unavailable"),
            ("Analysis",
             public_engine_label(self.summary.llm_provider)),
            ("Raw findings",
             str(getattr(
                 self.summary, "raw_findings_count", 0,
             ) or self.summary.total_findings)),
            ("Filtered findings",
             str(getattr(
                 self.summary, "filtered_findings_count", 0,
             ) or 0)),
            ("Reported findings",
             str(self.summary.total_findings)),
            ("Files scanned",
             str(getattr(self.summary, "files_scanned", 0))),
            ("Generated",
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ]

        for k, v in rows:
            t = Table(
                [[Paragraph(
                    f"<b>{html_mod.escape(k)}:</b>", s["Body"],
                ),
                  Paragraph(
                      html_mod.escape(str(v)), s["Body"],
                  )]],
                colWidths=[160, CW - 160],
            )
            t.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(t)

        # Warnings block
        if self.summary.warnings:
            story.append(Spacer(1, 8))
            story.append(Paragraph("Warnings", s["H2"]))
            for w in self.summary.warnings[:20]:
                story.append(Paragraph(
                    f"- {html_mod.escape(str(w))}", s["Small"],
                ))
        return story

    # ================================================================
    # Appendix — filtered findings
    # ================================================================
    def _filtered_appendix(self):
        s = self.styles
        filtered = list(self.summary.filtered_findings or [])
        story = [
            Paragraph('<a name="sec-filtered"/>', s["Body"]),
            CondPageBreak(160),
            ColoredHeader("6. Appendix: Filtered Findings"),
            Spacer(1, 10),
            Paragraph(
                f"{len(filtered)} finding(s) were dropped before "
                "triage by the baseline, suppression, dedup, or "
                "filter rules. They are listed here for "
                "traceability only and do not count against the "
                "scan threshold.",
                s["Body"],
            ),
            Spacer(1, 6),
        ]

        # Summary table by filter reason
        reason_counts: Counter = Counter()
        for f in filtered:
            reason_counts[f.filter_reason or "unspecified"] += 1
        if reason_counts:
            data = [["Reason", "Count"]]
            for reason, count in reason_counts.most_common():
                data.append([reason, str(count)])
            tbl = Table(data, colWidths=[200, 60])
            tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
                ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ]))
            story.append(tbl)
            story.append(Spacer(1, 10))

        # Detailed rows, capped to keep the appendix bounded.
        MAX_ROWS = 100
        for i, f in enumerate(filtered[:MAX_ROWS], 1):
            sev = reconcile_severity(f)
            sev_color = SEV_COLORS.get(
                sev, SEV_COLORS["UNKNOWN"],
            )
            sev_text = SEV_TEXT.get(sev, colors.white)
            rule = _display_rule(f.rule_id)
            loc = (
                f"{f.file_path}:{f.start_line or 0}"
                if f.file_path else "-"
            )
            reason = f.filter_reason or "unspecified"

            header = Table(
                [[
                    Paragraph(
                        f"<b>#{i}</b> "
                        f"{html_mod.escape(rule)}",
                        ParagraphStyle(
                            f"fh{i}", fontName="Helvetica-Bold",
                            fontSize=9, textColor=colors.white,
                        ),
                    ),
                    Paragraph(
                        f"<b>{_display_sev(sev).upper()}</b>",
                        ParagraphStyle(
                            f"fs{i}", fontName="Helvetica-Bold",
                            fontSize=8, textColor=sev_text,
                            alignment=2,
                        ),
                    ),
                ]],
                colWidths=[CW - 80, 80],
            )
            header.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, 0),
                 colors.HexColor("#4B5563")),
                ("BACKGROUND", (1, 0), (1, 0), sev_color),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))

            meta = Paragraph(
                f"<b>Filter:</b> {html_mod.escape(reason)} · "
                f"<b>Location:</b> {html_mod.escape(loc)}",
                s["Small"],
            )
            story.append(KeepTogether([header, Spacer(1, 3), meta]))
            story.append(Spacer(1, 6))

        if len(filtered) > MAX_ROWS:
            story.append(Paragraph(
                f"... and {len(filtered) - MAX_ROWS} more "
                "filtered finding(s) omitted. See the JSON "
                "export for the complete list.",
                s["Small"],
            ))

        return story