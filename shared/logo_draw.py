"""Draw the Fusen F-in-circle logo on a ReportLab canvas.

Uses simple arc primitives with correct angles so the two rings
meet cleanly at two bright fusion nodes on the left and right of
the circle. No bezier curves, no clipping, no math trickery.
"""
from __future__ import annotations

from reportlab.lib import colors


def draw_fusen_logo(
    c,
    x: float,
    y: float,
    size: float = 36,
    variant: str = "color",
) -> None:
    """Draw the Fusen F-in-circle logo.

    The bounding box is (x, y, x+size, y+size), where (x, y) is the
    bottom-left corner in ReportLab coordinates.

    variant: "color" for screen output, "mono" for print.
    """
    if variant == "mono":
        ring_color = colors.HexColor("#0B2545")
        f_color = colors.HexColor("#0B2545")
        node_fill = colors.white
        node_core = colors.HexColor("#0B2545")
    else:
        ring_color = colors.HexColor("#0ea5e9")
        f_color = colors.HexColor("#0369a1")
        node_fill = colors.HexColor("#e0f2fe")
        node_core = colors.white

    # Scale factor: SVG viewBox is 48 units, so 1 unit = size/48 pt.
    s = size / 48.0

    def sx(v: float) -> float:
        return x + v * s

    def sy(v: float) -> float:
        return y + (48 - v) * s

    cx = sx(24)
    cy = sy(24)
    r = 19 * s
    lw = max(1.2, 3.0 * s)

    # --- Ring: two semicircular arcs meeting at 9 and 3 o'clock ---
    c.saveState()
    c.setStrokeColor(ring_color)
    c.setLineWidth(lw)
    try:
        c.setLineCap(1)  # round
    except Exception:
        pass

    x1, y1 = cx - r, cy - r
    x2, y2 = cx + r, cy + r

    # Top arc: 180 -> 0 going counterclockwise via 90 (top of circle).
    c.arc(x1, y1, x2, y2, startAng=180, extent=-180)
    # Bottom arc: 0 -> -180 going clockwise via -90 (bottom of circle).
    c.arc(x1, y1, x2, y2, startAng=0, extent=-180)
    c.restoreState()

    # --- Fusion nodes at left and right where arcs meet ---
    c.saveState()
    c.setFillColor(node_fill)
    node_r = max(1.0, 3.0 * s)
    c.circle(sx(5), sy(24), node_r, stroke=0, fill=1)
    c.circle(sx(43), sy(24), node_r, stroke=0, fill=1)

    c.setFillColor(node_core)
    core_r = max(0.6, 1.4 * s)
    c.circle(sx(5), sy(24), core_r, stroke=0, fill=1)
    c.circle(sx(43), sy(24), core_r, stroke=0, fill=1)
    c.restoreState()

    # --- The F ---
    c.saveState()
    c.setFillColor(f_color)
    radius = max(0.5, 1.2 * s)

    # Stem: SVG rect (17.5, 14) w=4 h=20 -> ReportLab needs
    # bottom-left + width + height. In SVG y=14 is 14 units from
    # top, so in ReportLab the bottom is at sy(34).
    c.roundRect(sx(17.5), sy(34), 4 * s, 20 * s, radius, stroke=0, fill=1)
    # Top bar: SVG rect (17.5, 14) w=13.5 h=4
    c.roundRect(sx(17.5), sy(18), 13.5 * s, 4 * s, radius, stroke=0, fill=1)
    # Middle bar: SVG rect (17.5, 22) w=10.5 h=4
    c.roundRect(sx(17.5), sy(26), 10.5 * s, 4 * s, radius, stroke=0, fill=1)
    c.restoreState()


def draw_fusen_lockup(
    c,
    x: float,
    y: float,
    size: float = 36,
    text_color=None,
    variant: str = "color",
) -> None:
    """Draw the logo followed by the 'usen' wordmark."""
    if text_color is None:
        if variant == "mono":
            text_color = colors.HexColor("#0B2545")
        else:
            text_color = colors.white

    draw_fusen_logo(c, x, y, size, variant)

    c.saveState()
    c.setFillColor(text_color)
    c.setFont("Helvetica-Bold", size * 0.66)
    c.drawString(x + size * 0.85, y + size * 0.28, "usen")
    c.restoreState()
