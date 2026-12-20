"""Single combined SAST+DAST report (PDF/JSON/SARIF/HTML).

Shared by the cloud worker (GUI combined scans) — same cover,
colors and finding rendering as the standalone SAST/DAST reports
and the CLI `fusen combine` report.
"""
from pathlib import Path

# combined-report-style-v2: same cover/colors/styles as SAST+DAST PDFs
def _combined_payload(combined, sast_summary, dast_summary):
    """Dict for the single combined report (JSON/HTML/PDF share it)."""
    def _findings(summary):
        return [f.to_dict() for f in (summary.findings if summary else [])]
    payload = combined.to_dict()
    payload["report_type"] = "combined"
    payload["sast_findings"] = _findings(sast_summary)
    payload["dast_findings"] = _findings(dast_summary)
    payload["counts"] = {
        "sast": len(payload["sast_findings"]),
        "dast": len(payload["dast_findings"]),
        "combined": combined.total_findings,
        "correlations": len(combined.correlations or []),
    }
    by_corr = {}
    for f in combined.findings:
        if getattr(f, "correlation_id", None):
            by_corr.setdefault(f.correlation_id, []).append(f)
    by_fid = {str(getattr(f, "finding_id", "")): f for f in combined.findings}
    for corr in payload.get("correlations") or []:
        proof = []
        linked = list(by_corr.get(corr.get("id"), []))
        for key in ("primary_finding_id", "secondary_finding_id"):
            f = by_fid.get(str(corr.get(key) or ""))
            if f is not None and f not in linked:
                linked.append(f)
        for f in linked:
            proof.append({
                "source": f.source, "rule_id": f.rule_id,
                "severity": f.severity, "file_path": f.file_path,
                "start_line": f.start_line, "url": f.url,
                "field_name": f.field_name, "payload": f.payload,
                "evidence": f.evidence,
                "exploitation_steps": f.exploitation_steps,
            })
        corr["proof"] = proof
    return payload


def _combined_pdf(path, payload, combined, sast_summary, dast_summary):
    """Combined PDF reusing the SAST/DAST report design system.

    Cover, ColoredHeader, KpiBox, severity palette/badges, chart,
    header band and footer all come from sast.reporting.pdf_report
    (identical constants in dast.reporting.pdf_report); detailed
    findings are rendered by each edition generator's own
    _render_finding/_render so formatting matches the standalone
    SAST and DAST reports exactly.
    """
    import html as _html
    from collections import Counter

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        CondPageBreak, HRFlowable, PageBreak, Paragraph, SimpleDocTemplate,
        Spacer, Table, TableStyle,
    )
    from sast.reporting.pdf_report import (
        ACCENT, BOTTOM, CW, GRAY_BG, GRAY_LINE, MARGIN, NAVY,
        SEV_COLORS, SEV_TEXT, TOP, ColoredHeader, CoverPage, KpiBox,
        NumberedCanvas, SastReportGenerator, _display_sev, _styles,
    )
    from shared.reporting.charts import SeverityBarChart

    esc = _html.escape
    s = _styles()
    counts = payload["counts"]
    target = str(payload.get("target") or "")
    title = "Combined SAST + DAST Security Report"

    doc = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=TOP, bottomMargin=BOTTOM, title=title, author="Fusen",
    )
    story = []

    # --- Cover (same CoverPage flowable as SAST report) ---
    cover_counts = {
        "total": counts["combined"],
        "raw": counts["sast"] + counts["dast"],
        "filtered": 0,
        "true_positive": combined.verdict_counts.get(
            "TRUE_POSITIVE", 0),
        "false_positive": combined.verdict_counts.get(
            "FALSE_POSITIVE", 0),
        "uncertain": combined.verdict_counts.get("UNCERTAIN", 0),
    }
    story.append(CoverPage(
        combined, target[:60], cover_counts,
        title_lines=["Combined SAST + DAST", "Security Report"],
        subtitle="Source code and live application analysis, "
                 "correlated with proof",
    ))
    story.append(PageBreak())

    # --- Table of contents (same style as SAST/DAST) ---
    story.append(ColoredHeader("Table of Contents"))
    story.append(Spacer(1, 20))
    for entry in ("1. Executive Summary",
                  "2. Correlations (code flaw -> exploiting request)",
                  "3. SAST Detailed Findings",
                  "4. DAST Detailed Findings"):
        story.append(Paragraph(entry, s["TOCEntry"]))
        story.append(HRFlowable(
            width="100%", thickness=0.4, color=GRAY_LINE,
            spaceBefore=2, spaceAfter=8))
    story.append(PageBreak())

    # --- 1. Executive summary: KPI tiles + severity chart ---
    story.append(ColoredHeader("1. Executive Summary"))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        f"A combined static (SAST + SCA + secrets) and dynamic "
        f"(DAST) assessment was performed against "
        f"<b>{esc(target)}</b> on "
        f"{esc(str(payload.get('scan_date') or ''))}. "
        f"SAST produced {counts['sast']} finding(s) and DAST "
        f"{counts['dast']} finding(s); correlation merged them into "
        f"{counts['combined']} combined finding(s) with "
        f"{counts['correlations']} correlated pair(s) linking a "
        f"code flaw to the request that exploits it.", s["Body"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Key metrics", s["H2"]))
    story.append(Spacer(1, 4))
    tile_w = 40 * mm
    tiles = [
        ("SAST findings", counts["sast"], NAVY),
        ("DAST findings", counts["dast"], ACCENT),
        ("Correlations", counts["correlations"],
         SEV_COLORS["HIGH"]),
        ("Combined", counts["combined"], SEV_COLORS["MEDIUM"]),
    ]
    row = Table([[KpiBox(l, v, c, tile_w) for l, v, c in tiles]],
                colWidths=[tile_w] * 4)
    row.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(row)
    story.append(Spacer(1, 14))
    story.append(Paragraph("Severity distribution", s["H2"]))
    sev_counts = Counter(
        (f.get("severity") or "UNKNOWN").upper()
        for f in payload["sast_findings"] + payload["dast_findings"])
    story.append(Spacer(1, 4))
    story.append(SeverityBarChart(
        dict(sev_counts), width=CW - 20, bar_height=14, gap=6))
    story.append(Spacer(1, 6))
    table_data = [["Severity", "Count"]]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        table_data.append(
            [_display_sev(sev), str(sev_counts.get(sev, 0))])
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
    story.append(PageBreak())

    # --- 2. Correlations with proof (severity badge headers) ---
    story.append(ColoredHeader(
        "2. Correlations (code flaw -> exploiting request)"))
    story.append(Spacer(1, 8))
    correlations = payload.get("correlations") or []
    if not correlations:
        story.append(Paragraph(
            "No correlations were identified in this scan. "
            "SAST and DAST findings are listed separately below.",
            s["Body"]))
    for i, corr in enumerate(correlations, 1):
        if i > 1:
            story.append(CondPageBreak(260))
        sev = str(corr.get("combined_severity")
                  or "UNKNOWN").upper()
        sev_color = SEV_COLORS.get(sev, SEV_COLORS["UNKNOWN"])
        sev_text = SEV_TEXT.get(sev, colors.white)
        story.append(HRFlowable(
            width="100%", thickness=3, color=sev_color,
            spaceBefore=0, spaceAfter=8))
        header = Table(
            [[Paragraph(
                f"<b>CORR #{i}</b> <font size='8' color='#cbd5e1'>"
                f"{esc(str(corr.get('combined_title') or ''))}</font>",
                ParagraphStyle(
                    f"ch{i}", fontName="Helvetica-Bold", fontSize=11,
                    textColor=colors.white)),
              Paragraph(
                  f"<b>{_display_sev(sev).upper()}</b>",
                  ParagraphStyle(
                      f"cs{i}", fontName="Helvetica-Bold",
                      fontSize=10, textColor=sev_text, alignment=2))]],
            colWidths=[CW - 90, 90])
        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), NAVY),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(header)
        story.append(Spacer(1, 8))
        if corr.get("combined_description"):
            story.append(Paragraph(
                esc(str(corr["combined_description"]))[:2000],
                s["Body"]))
        for p in corr.get("proof") or []:
            loc = p.get("file_path") or p.get("url") or ""
            if p.get("start_line"):
                loc = f"{loc}:{p['start_line']}"
            story.append(Paragraph(
                f"<b>{esc(str(p.get('source') or ''))} proof:</b> "
                f"{esc(str(p.get('rule_id') or ''))} at "
                f"{esc(str(loc))}", s["Small"]))
            if p.get("payload"):
                story.append(Paragraph(
                    f"<b>Payload:</b> "
                    f"{esc(str(p['payload']))[:500]}", s["Small"]))
            if p.get("evidence"):
                story.append(Paragraph(
                    esc(str(p["evidence"]))[:1000], s["Code"]))
        story.append(Spacer(1, 10))

    # --- 3. SAST detailed findings (SAST generator rendering) ---
    story.append(PageBreak())
    story.append(ColoredHeader("3. SAST Detailed Findings"))
    story.append(Spacer(1, 8))
    if sast_summary is not None and sast_summary.findings:
        gen = SastReportGenerator(
            sast_summary, include_false_positives=True)
        for i, f in enumerate(gen._sorted_findings(), 1):
            if i > 1:
                story.append(CondPageBreak(300))
            story.extend(gen._render_finding(i, f))
    else:
        story.append(Paragraph(
            "No SAST findings to report.", s["Body"]))

    # --- 4. DAST detailed findings (DAST generator rendering) ---
    story.append(PageBreak())
    story.append(ColoredHeader("4. DAST Detailed Findings"))
    story.append(Spacer(1, 8))
    if dast_summary is not None and dast_summary.findings:
        try:
            from dast.reporting.pdf_report import DastReportGenerator
            gen = DastReportGenerator(dast_summary)
            for i, f in enumerate(gen._sorted_findings(), 1):
                if i > 1:
                    story.append(CondPageBreak(300))
                story.extend(gen._render(i, f))
        except Exception:
            # DAST package import pulls browser deps; never lose the
            # whole combined PDF over detailed rendering.
            for i, f in enumerate(dast_summary.findings, 1):
                story.append(Paragraph(
                    f"<b>{i}. {esc(str(f.rule_id or ''))}</b> "
                    f"[{esc(str(f.severity or ''))}] "
                    f"{esc(str(f.url or ''))}", s["Body"]))
                if f.description:
                    story.append(Paragraph(
                        esc(str(f.description))[:1000], s["Small"]))
                if f.evidence:
                    story.append(Paragraph(
                        esc(str(f.evidence))[:1000], s["Code"]))
                story.append(Spacer(1, 8))
    else:
        story.append(Paragraph(
            "No DAST findings to report.", s["Body"]))

    doc.build(story, canvasmaker=lambda *a, **kw: NumberedCanvas(
        *a, target=target[:60], title=title, **kw))
    return path


def _combined_html(payload):
    """Combined HTML in the DAST HTML report's dark styling."""
    import html as _html
    esc = _html.escape
    counts = payload["counts"]
    parts = [
        "<!DOCTYPE html><html><head><meta charset=\"UTF-8\">",
        "<title>Combined SAST + DAST Security Report</title>",
        "<style>",
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',"
        "sans-serif;background:#0a0e17;color:#e0e7f0;padding:40px 20px;"
        "line-height:1.6}",
        ".container{max-width:1300px;margin:0 auto;background:#111827;"
        "border-radius:16px;padding:40px;border:1px solid #1e293b}",
        "h1{font-size:2.2em;background:linear-gradient(135deg,#60a5fa,"
        "#a78bfa);-webkit-background-clip:text;"
        "-webkit-text-fill-color:transparent}",
        "h2{color:#60a5fa;font-size:1.6em;margin:30px 0 15px;"
        "border-bottom:2px solid #1e293b;padding-bottom:10px}",
        ".badge{display:inline-block;padding:2px 12px;"
        "border-radius:20px;font-size:0.7em;font-weight:600;"
        "text-transform:uppercase}",
        ".Critical{background:#ef4444;color:white}",
        ".High{background:#f59e0b;color:black}",
        ".Medium{background:#eab308;color:black}",
        ".Low{background:#22c55e;color:black}",
        ".Info{background:#3b82f6;color:white}",
        ".card{background:#1e293b;border-radius:12px;padding:20px;"
        "margin:20px 0;border-left:4px solid #60a5fa}",
        "</style></head><body><div class=\"container\">",
        "<h1>Combined SAST + DAST Security Report</h1>",
        f"<p><b>Target:</b> {esc(str(payload.get('target') or ''))} | "
        f"<b>Date:</b> {esc(str(payload.get('scan_date') or ''))}</p>",
        f"<p>SAST findings: {counts['sast']} | DAST findings: "
        f"{counts['dast']} | Correlations: {counts['correlations']} "
        f"| Combined: {counts['combined']}</p>",
        "<h2>Correlations (code flaw &rarr; exploiting request)</h2>",
    ]
    correlations = payload.get("correlations") or []
    if not correlations:
        parts.append("<p>No correlations were identified.</p>")
    for corr in correlations:
        sev = str(corr.get("combined_severity") or "Info")
        parts.append(
            f"<div class='card'><h3>"
            f"{esc(str(corr.get('combined_title') or ''))} "
            f"<span class='badge {esc(sev.capitalize())}'>"
            f"{esc(sev)}</span></h3>"
            f"<p>{esc(str(corr.get('combined_description') or ''))}</p>")
        for p in corr.get("proof") or []:
            loc = p.get("file_path") or p.get("url") or ""
            if p.get("start_line"):
                loc = f"{loc}:{p['start_line']}"
            parts.append(
                f"<p style='color:#94a3b8;font-size:0.85em;'>"
                f"<b>{esc(str(p.get('source') or ''))} proof:</b> "
                f"{esc(str(p.get('rule_id') or ''))} at "
                f"{esc(str(loc))}</p>")
            if p.get("payload"):
                parts.append(
                    f"<p style='color:#a78bfa;font-family:monospace;'>"
                    f"Payload: {esc(str(p['payload']))}</p>")
            if p.get("evidence"):
                parts.append(
                    f"<div style='background:#0f172a;padding:10px;"
                    f"border-radius:6px;'>"
                    f"{esc(str(p['evidence'])[:1000])}</div>")
        parts.append("</div>")
    for heading, key in (("SAST Findings", "sast_findings"),
                         ("DAST Findings", "dast_findings")):
        parts.append(f"<h2>{heading}</h2>")
        if not payload[key]:
            parts.append("<p>No findings.</p>")
        for f in payload[key]:
            sev = str(f.get("severity") or "Info")
            loc = f.get("file_path") or f.get("url") or ""
            if f.get("start_line"):
                loc = f"{loc}:{f['start_line']}"
            parts.append(
                f"<div class='card'><h3>{esc(str(f.get('rule_id') or ''))} "
                f"<span class='badge {esc(sev.capitalize())}'>"
                f"{esc(sev)}</span></h3>"
                f"<p>{esc(str(f.get('description') or '')[:1000])}</p>"
                f"<p style='color:#60a5fa;word-break:break-all;'>"
                f"{esc(str(loc))}</p></div>")
    parts.append("</div></body></html>")
    return "".join(parts)



def _split_summaries(summary):
    """Split merged findings into SAST-side and DAST-side summaries."""
    from copy import copy
    sast = copy(summary); dast = copy(summary)
    findings = list(summary.findings or [])
    sast.findings = [f for f in findings
                     if str(getattr(f, "source", "") or "").upper() != "DAST"]
    dast.findings = [f for f in findings
                     if str(getattr(f, "source", "") or "").upper() == "DAST"]
    for sub in (sast, dast):
        try:
            sub.total_findings = len(sub.findings)
            sub.recompute_counts()
        except Exception:
            pass
    return sast, dast


def write_combined_reports(summary, out_dir, formats=("pdf", "json", "sarif")):
    """Write combined_report.<ext> into out_dir. Returns {fmt: Path}."""
    import json as _json
    out_dir = Path(out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    sast_summary, dast_summary = _split_summaries(summary)
    payload = _combined_payload(summary, sast_summary, dast_summary)
    written = {}
    if "json" in formats:
        p = out_dir / "combined_report.json"
        p.write_text(_json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        written["json"] = p
    if "sarif" in formats:
        try:
            from sast.reporting.sarif_report import write_sarif
            p = out_dir / "combined_report.sarif"
            write_sarif(summary, str(p)); written["sarif"] = p
        except Exception:
            pass
    if "html" in formats:
        p = out_dir / "combined_report.html"
        p.write_text(_combined_html(payload), encoding="utf-8")
        written["html"] = p
    if "pdf" in formats:
        p = out_dir / "combined_report.pdf"
        _combined_pdf(p, payload, summary, sast_summary, dast_summary)
        written["pdf"] = p
    return written
