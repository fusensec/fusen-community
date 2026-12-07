"""Generate a PDF report of correlated findings.

Uses ReportLab directly (no scanner-core imports). The worker calls
this after correlation runs, and uploads the result alongside the
base SAST/DAST report.
"""
from __future__ import annotations

import html as html_mod
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
    Table, TableStyle,
)

logger = logging.getLogger(__name__)

# --- Palette (matches the cloud UI dark theme is not appropriate
# for a printable report — use a light professional palette) ---
NAVY = colors.HexColor("#0B2545")
ACCENT = colors.HexColor("#0EA5E9")
GRAY_LINE = colors.HexColor("#D6D9DE")
GRAY_TEXT = colors.HexColor("#555555")
GRAY_BG = colors.HexColor("#F5F6F8")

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

PAGE_W, PAGE_H = A4
MARGIN = 50
CW = PAGE_W - MARGIN * 2


def _styles():
    styles = getSampleStyleSheet()

    def ensure(name, **kwargs):
        if name not in styles:
            styles.add(ParagraphStyle(name, **kwargs))

    ensure("CorrH1", fontName="Helvetica-Bold", fontSize=18, leading=22,
           textColor=NAVY, spaceBefore=8, spaceAfter=10)
    ensure("CorrH2", fontName="Helvetica-Bold", fontSize=12, leading=16,
           textColor=ACCENT, spaceBefore=10, spaceAfter=4)
    ensure("CorrBody", fontName="Helvetica", fontSize=10, leading=14,
           textColor=colors.HexColor("#1e293b"), spaceAfter=6)
    ensure("CorrBodySmall", fontName="Helvetica", fontSize=8.5, leading=12,
           textColor=colors.HexColor("#1e293b"))
    ensure("CorrCode", fontName="Courier", fontSize=7.5, leading=10,
           textColor=colors.HexColor("#1B1B1B"),
           backColor=GRAY_BG, borderColor=GRAY_LINE, borderWidth=0.4,
           borderPadding=4, spaceBefore=4, spaceAfter=4)
    ensure("CorrMeta", fontName="Helvetica-Oblique", fontSize=8,
           textColor=GRAY_TEXT)
    return styles


def generate_correlated_pdf(
    scan_id: str,
    correlations: list[dict],
    findings_by_id: dict[str, dict],
    output_path: str,
    *,
    target: str = "",
) -> str:
    """Write the correlations PDF. Returns the output path."""
    styles = _styles()
    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN, bottomMargin=MARGIN,
        title=f"Correlated Findings — {scan_id}",
        author="Security Scanner",
    )

    story = []

    # --- Cover header ---
    story.append(Paragraph(
        "Correlated Findings", styles["CorrH1"],
    ))
    story.append(Paragraph(
        "Static and dynamic analysis that describe the same "
        "vulnerability, merged into one entry.",
        styles["CorrBody"],
    ))
    story.append(Spacer(1, 6))

    summary_rows = [
        ["Scan ID", scan_id],
        ["Target", target or "—"],
        ["Correlations", str(len(correlations))],
        ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
    ]
    summary_tbl = Table(
        [[Paragraph(f"<b>{k}</b>", styles["CorrBodySmall"]),
          Paragraph(html_mod.escape(str(v)), styles["CorrBodySmall"])]
         for k, v in summary_rows],
        colWidths=[100, CW - 100],
    )
    summary_tbl.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("BACKGROUND", (0, 0), (-1, -1), GRAY_BG),
        ("BOX", (0, 0), (-1, -1), 0.4, GRAY_LINE),
    ]))
    story.append(summary_tbl)
    story.append(Spacer(1, 16))

    if not correlations:
        story.append(Paragraph(
            "No correlations were identified in this scan.",
            styles["CorrBody"],
        ))
        doc.build(story)
        return output_path

    # --- Each correlation ---
    for i, corr in enumerate(correlations, 1):
        block = _render_correlation(
            i, corr, findings_by_id, styles,
        )
        story.append(KeepTogether(block[:3]))  # header + meta stay together
        story.extend(block[3:])
        story.append(Spacer(1, 14))

    doc.build(story)
    return output_path


def _render_correlation(
    idx: int,
    corr: dict,
    findings_by_id: dict[str, dict],
    styles,
) -> list:
    sev = (corr.get("combined_severity") or "UNKNOWN").upper()
    sev_color = SEV_COLORS.get(sev, SEV_COLORS["UNKNOWN"])
    sev_text = SEV_TEXT.get(sev, colors.white)

    primary = findings_by_id.get(str(corr.get("primary_finding_id"))) or {}
    secondary = findings_by_id.get(str(corr.get("secondary_finding_id"))) or {}

    blocks: list = []

    # --- Header ---
    title = html_mod.escape(
        str(corr.get("combined_title") or "Correlated finding")
    )
    header_tbl = Table(
        [[
            Paragraph(
                f"<b>{idx}. {title}</b>",
                ParagraphStyle(
                    f"h{idx}", fontName="Helvetica-Bold", fontSize=11,
                    textColor=colors.white,
                ),
            ),
            Paragraph(
                f"<b>{sev}</b>",
                ParagraphStyle(
                    f"s{idx}", fontName="Helvetica-Bold", fontSize=10,
                    textColor=sev_text, alignment=2,
                ),
            ),
        ]],
        colWidths=[CW - 90, 90],
    )
    header_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), NAVY),
        ("BACKGROUND", (1, 0), (1, 0), sev_color),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    blocks.append(header_tbl)
    blocks.append(Spacer(1, 6))

    # --- Meta ---
    meta_rows = []
    conf = corr.get("confidence_score")
    if conf is not None:
        meta_rows.append(["Confidence", f"{conf}/100"])
    signals = corr.get("match_signals") or {}
    if signals:
        hits = []
        if "cwe_exact" in signals:
            hits.append("CWE: " + ", ".join(signals["cwe_exact"]))
        if "cwe_family" in signals:
            hits.append("CWE family: " + ", ".join(signals["cwe_family"]))
        if "route_matches" in signals:
            hits.append("Route: " + ", ".join(signals["route_matches"][:3]))
        if "field_in_code" in signals:
            hits.append("Field: " + signals["field_in_code"])
        if hits:
            meta_rows.append(["Signals", "; ".join(hits)])

    if meta_rows:
        meta_tbl = Table(
            [[Paragraph(f"<b>{k}</b>", styles["CorrBodySmall"]),
              Paragraph(html_mod.escape(str(v)), styles["CorrBodySmall"])]
             for k, v in meta_rows],
            colWidths=[80, CW - 80],
        )
        meta_tbl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("BOX", (0, 0), (-1, -1), 0.3, GRAY_LINE),
        ]))
        blocks.append(meta_tbl)
        blocks.append(Spacer(1, 6))

    # --- Two source findings side by side ---
    left = _source_column(primary, "Static (SAST)", styles)
    right = _source_column(secondary, "Dynamic (DAST)", styles)
    both = Table([[left, right]], colWidths=[CW / 2, CW / 2])
    both.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("BOX", (0, 0), (-1, -1), 0.3, GRAY_LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
    ]))
    blocks.append(both)
    blocks.append(Spacer(1, 6))

    # --- Combined description ---
    desc = str(corr.get("combined_description") or "").strip()
    if desc:
        blocks.append(Paragraph("Analysis", styles["CorrH2"]))
        for para in desc.split("\n\n"):
            para = para.strip()
            if not para:
                continue
            blocks.append(Paragraph(
                html_mod.escape(para), styles["CorrBody"],
            ))

    # --- Combined mitigation ---
    mit = str(corr.get("combined_mitigation") or "").strip()
    if mit:
        blocks.append(Paragraph("Remediation", styles["CorrH2"]))
        mit_tbl = Table(
            [[Paragraph(html_mod.escape(mit), styles["CorrBody"])]],
            colWidths=[CW],
        )
        mit_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#ecfdf5")),
            ("BOX", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#22c55e")),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        blocks.append(mit_tbl)

    return blocks


def _source_column(f: dict, label: str, styles) -> Paragraph:
    """Render one side of the pair as a Paragraph."""
    parts = [f"<b>{label}</b>"]

    rule = f.get("rule_id") or "—"
    parts.append(f"<b>Rule:</b> {html_mod.escape(str(rule))}")

    loc = f.get("file_path") or f.get("url") or "—"
    if f.get("start_line"):
        loc = f"{loc}:{f['start_line']}"
    parts.append(f"<b>Location:</b> {html_mod.escape(str(loc))}")

    sev = f.get("severity") or "—"
    parts.append(f"<b>Severity:</b> {html_mod.escape(str(sev))}")

    cwe = f.get("cwe") or []
    if cwe:
        parts.append(f"<b>CWE:</b> {html_mod.escape(', '.join(cwe))}")

    desc = str(f.get("description") or "").strip()
    if desc:
        parts.append("<br/>" + html_mod.escape(desc[:400]))

    snippet = str(f.get("code_snippet") or "").strip()
    if snippet:
        parts.append(
            "<br/><font name='Courier' size='7'>"
            + html_mod.escape(snippet[:300])
            + "</font>"
        )

    return Paragraph(
        "<br/>".join(parts), styles["CorrBodySmall"],
    )
