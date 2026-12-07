"""Custom ReportLab flowables shared by the SAST and DAST reports.

Currently exposes one flowable: ``SeverityBarChart``. It draws a
horizontal bar chart for severity distribution using the same
color palette as the rest of the reports. Bars are scaled against
the maximum count so the shape of the distribution is immediately
visible, not just the numbers.
"""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.platypus import Flowable


# Same severity palette used by both PDF reports. Kept by value
# here so this module has no import dependency on either report.
_SEV_COLORS = {
    "CRITICAL": colors.HexColor("#7A0B1F"),
    "HIGH": colors.HexColor("#C0392B"),
    "MEDIUM": colors.HexColor("#E67E22"),
    "LOW": colors.HexColor("#B7950B"),
    "INFO": colors.HexColor("#3498DB"),
    "UNKNOWN": colors.HexColor("#7F8C8D"),
}

_NAVY = colors.HexColor("#0B2545")
_TRACK = colors.HexColor("#EEF0F3")


class SeverityBarChart(Flowable):
    """Horizontal bar chart of severity counts.

    Parameters
    ----------
    counts:
        ``{"CRITICAL": 2, "HIGH": 4, ...}``. Missing severities
        render as zero-length bars.
    width:
        Desired chart width in points. The flowable shrinks to fit
        if the page column is narrower.
    bar_height:
        Height of each bar in points.
    gap:
        Vertical gap between bars in points.
    """

    _ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

    def __init__(
        self,
        counts: dict,
        width: float = 440.0,
        bar_height: float = 14.0,
        gap: float = 6.0,
    ) -> None:
        super().__init__()
        self.counts = counts or {}
        self.width = float(width)
        self.bar_height = float(bar_height)
        self.gap = float(gap)
        self._label_w = 78.0
        self._count_w = 32.0
        self.height = (
            len(self._ORDER) * (self.bar_height + self.gap)
            - self.gap
        )

    def wrap(self, avail_width, avail_height):
        if avail_width and avail_width < self.width:
            self.width = float(avail_width)
        return self.width, self.height

    def draw(self):
        c = self.canv
        c.saveState()
        try:
            values = [
                int(self.counts.get(s, 0) or 0)
                for s in self._ORDER
            ]
            max_val = max(values) if values else 0
            bar_x = self._label_w
            bar_w = max(
                self.width - self._label_w - self._count_w,
                40.0,
            )
            y = self.height - self.bar_height

            for sev, val in zip(self._ORDER, values):
                color = _SEV_COLORS.get(
                    sev, _SEV_COLORS["UNKNOWN"],
                )

                # Label
                c.setFillColor(color)
                c.setFont("Helvetica-Bold", 9)
                c.drawString(0, y + 4, sev)

                # Track (background)
                c.setFillColor(_TRACK)
                c.rect(bar_x, y, bar_w, self.bar_height,
                       stroke=0, fill=1)

                # Filled bar
                if max_val > 0 and val > 0:
                    fill_w = (val / max_val) * bar_w
                    c.setFillColor(color)
                    c.rect(bar_x, y, fill_w, self.bar_height,
                           stroke=0, fill=1)

                # Count at right edge
                c.setFillColor(_NAVY)
                c.setFont("Helvetica-Bold", 9)
                c.drawRightString(
                    self.width, y + 4, str(val),
                )

                y -= self.bar_height + self.gap
        finally:
            c.restoreState()


def severity_counts_for(findings) -> dict:
    """Return a ``{severity: count}`` dict for a list of findings.

    Accepts Finding objects from ``core.models``. Uses
    ``reconcile_severity`` so the counts match the report.
    Severities outside the five standard levels are folded into
    UNKNOWN.
    """
    from shared.severity import reconcile_severity

    out = {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0,
        "LOW": 0, "INFO": 0,
    }
    for f in findings or []:
        sev = reconcile_severity(f)
        if sev in out:
            out[sev] += 1
        else:
            out.setdefault("UNKNOWN", 0)
            out["UNKNOWN"] += 1
    return out