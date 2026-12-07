"""HTML report for DAST findings.

Renders a DAST ``ScanSummary`` as a single self-contained HTML
document. Includes target metadata, WAF probe result, detected
tech stack, per-finding severity badges, evidence, remediation,
and exploitation steps.

OOB evidence
------------
A finding with non-empty ``oob_interactions`` renders an
"Out-of-band confirmation" block listing each interaction's
protocol, remote IP, and timestamp. Findings with no OOB evidence
render exactly as before — the block is conditional on the list
being non-empty, so a scan with OOB off produces the same output
it always has.
"""
from __future__ import annotations

import html
from datetime import datetime
from typing import List

from core.models import ScanSummary
from core.enums import FindingSource
from shared.report_utils import public_engine_label


_OWASP_NAMES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A07:2021": "Identification and Authentication Failures",
    "A10:2021": "Server-Side Request Forgery",
}


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _waf_label(summary: ScanSummary) -> str:
    probed = bool(getattr(summary, "waf_probed", False))
    detected = bool(getattr(summary, "waf_detected", False))
    name = str(getattr(summary, "waf_name", "") or "")
    if probed and detected:
        return (
            f"<b>WAF:</b> detected ({_esc(name)}) — "
            f"evasion payloads applied"
        )
    if probed:
        return (
            "<b>WAF:</b> none detected — evasion payloads "
            "skipped"
        )
    return "<b>WAF:</b> not probed"


def _stack_label(summary: ScanSummary) -> str:
    summary_txt = str(
        getattr(summary, "tech_stack_summary", "") or "",
    ).strip()
    if not summary_txt or summary_txt == "unknown":
        return ""
    langs = list(getattr(summary, "tech_stack_languages", []) or [])
    fws = list(getattr(summary, "tech_stack_frameworks", []) or [])
    cms = str(getattr(summary, "tech_stack_cms", "") or "").strip()

    bits: list[str] = []
    if langs:
        bits.append(f"<b>Languages:</b> {_esc(', '.join(langs[:4]))}")
    if fws:
        bits.append(f"<b>Frameworks:</b> {_esc(', '.join(fws[:4]))}")
    if cms:
        bits.append(f"<b>CMS:</b> {_esc(cms)}")
    return " · ".join(bits)


class HtmlReportGenerator:
    """Renders a DAST ScanSummary as HTML."""

    def __init__(self, summary: ScanSummary, llm_provider: str = "") -> None:
        self.summary = summary
        self.llm_provider = llm_provider or summary.llm_provider

    def generate(self) -> str:
        s = self.summary
        findings = s.findings

        waf_html = _waf_label(s)
        stack_html = _stack_label(s)

        html_parts = [
            "<!DOCTYPE html><html><head><meta charset=\"UTF-8\">",
            "<title>DAST Security Report</title>",
            "<style>",
            "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',"
            "sans-serif;background:#0a0e17;color:#e0e7f0;padding:40px 20px;"
            "line-height:1.6}",
            ".container{max-width:1300px;margin:0 auto;background:#111827;"
            "border-radius:16px;padding:40px;border:1px solid #1e293b}",
            "h1{font-size:2.2em;background:linear-gradient(135deg,#60a5fa,"
            "#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:"
            "transparent}",
            "h2{color:#60a5fa;font-size:1.6em;margin:30px 0 15px;"
            "border-bottom:2px solid #1e293b;padding-bottom:10px}",
            ".badge{display:inline-block;padding:2px 12px;border-radius:20px;"
            "font-size:0.7em;font-weight:600;text-transform:uppercase}",
            ".Critical{background:#ef4444;color:white}",
            ".High{background:#f59e0b;color:black}",
            ".Medium{background:#eab308;color:black}",
            ".Low{background:#22c55e;color:black}",
            ".Info{background:#3b82f6;color:white}",
            ".oob-block{margin-top:12px;background:#0c1f2c;"
            "border-left:3px solid #0ea5e9;border-radius:6px;padding:12px}",
            ".oob-block dt{color:#7dd3fc;font-size:0.75em;"
            "text-transform:uppercase;letter-spacing:0.05em;"
            "font-weight:600}",
            ".oob-block dd{color:#e0e7f0;font-size:0.85em;margin:2px 0 8px;"
            "font-family:monospace;word-break:break-all}",
            "</style></head><body><div class=\"container\">",
            "<h1>DAST Security Report</h1>",
            f"<p><b>Target:</b> {_esc(s.target)} | "
            f"<b>Date:</b> {_esc(s.scan_date)} | "
            f"<b>Duration:</b> {s.duration_seconds:.0f}s</p>",
            f"<p>Pages scanned: {s.pages_scanned} | "
            f"Total findings: {s.total_findings}</p>",
            f"<p>{waf_html}</p>",
        ]

        if stack_html:
            html_parts.append(f"<p>{stack_html}</p>")

        if s.throttle_detected:
            html_parts.append(
                "<p style='color:#fca5a5;'><b>WARNING: Throttle detected "
                "- timing findings may be unreliable.</b></p>"
            )
        if s.scan_truncated:
            html_parts.append(
                "<p style='color:#fcd34d;'><b>Partial scan - time limit "
                "reached.</b></p>"
            )

        html_parts.append("<h2>Findings</h2>")
        if not findings:
            html_parts.append("<p>No findings.</p>")
        for f in findings:
            html_parts.append(self._render(f))

        html_parts.append(
            f"<p style='color:#94a3b8;font-size:0.8em;margin-top:30px;'>"
            f"Analysis: {_esc(public_engine_label(self.llm_provider))} | "
            f"{datetime.now().isoformat()}</p>"
        )
        html_parts.append("</div></body></html>")
        return "".join(html_parts)

    def _render(self, f) -> str:
        parts = [
            f"<div style='background:#1e293b;border-radius:12px;"
            f"padding:20px;margin:20px 0;border-left:4px solid'>",
            f"<h3>{_esc(f.rule_id)} "
            f"<span class='badge {_esc(f.severity.capitalize())}'>"
            f"{_esc(f.severity)}</span></h3>",
            f"<p>{_esc(f.description)}</p>",
            f"<p style='color:#94a3b8;font-size:0.85em;'>"
            f"CWE: {_esc(', '.join(f.cwe))} | "
            f"Confidence: {_esc(f.confidence)}</p>",
        ]
        if f.url:
            parts.append(
                f"<p style='color:#60a5fa;word-break:break-all;'>"
                f"URL: {_esc(f.url)}</p>"
            )
        if f.payload:
            parts.append(
                f"<p style='color:#a78bfa;font-family:monospace;'>"
                f"Payload: {_esc(f.payload)}</p>"
            )
        if f.exploitation_steps:
            parts.append("<ol>")
            for step in f.exploitation_steps:
                parts.append(f"<li>{_esc(step)}</li>")
            parts.append("</ol>")
        if f.mitigation:
            parts.append(
                f"<div style='background:#0f172a;padding:10px;"
                f"border-radius:6px;border-left:3px solid #22c55e;'>"
                f"{_esc(f.mitigation)}</div>"
            )

        # --- OOB evidence block ----------------------------------
        # Rendered only when the finding carries OOB interactions.
        # Empty list means no block, and the finding renders
        # exactly as it did before OOB support existed.
        interactions = getattr(f, "oob_interactions", []) or []
        if interactions:
            parts.append("<dl class='oob-block'>")
            parts.append(
                "<dt style='font-size:0.85em;text-transform:uppercase;"
                "letter-spacing:0.05em;color:#0ea5e9;font-weight:600;"
                "margin-bottom:6px;'>Out-of-band confirmation</dt>"
            )
            for inter in interactions:
                proto = str(inter.get("protocol") or "callback").upper()
                addr = str(inter.get("remote_address") or "unknown")
                ts = str(inter.get("timestamp") or "unknown time")
                parts.append(
                    f"<dd style='margin:0 0 8px 0;'>"
                    f"<strong>{_esc(proto)}</strong> from "
                    f"<code style='color:#7dd3fc;'>{_esc(addr)}</code> "
                    f"at <code style='color:#7dd3fc;'>{_esc(ts)}</code>"
                    f"</dd>"
                )
                raw = str(inter.get("raw") or "").strip()
                if raw:
                    parts.append(
                        f"<dd style='font-size:0.75em;color:#94a3b8;"
                        f"font-family:monospace;margin:0 0 6px 0;'>"
                        f"{_esc(raw[:200])}</dd>"
                    )
            parts.append("</dl>")

        parts.append("</div>")
        return "".join(parts)