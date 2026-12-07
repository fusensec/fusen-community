"""Verify PDF display helpers."""
from core.models import Finding
from dast.reporting.pdf_report import (
    _display_rule, _display_sev, _resolve_location, _cvss_for, _valid_png,
)


# ====================================================================
# Severity
# ====================================================================
def test_display_sev_titlecase():
    assert _display_sev("CRITICAL") == "Critical"
    assert _display_sev("critical") == "Critical"
    assert _display_sev("High") == "High"
    assert _display_sev("") == "Unknown"
    assert _display_sev(None) == "Unknown"


# ====================================================================
# Rule display
# ====================================================================
def test_display_rule_header_uses_short_name():
    assert (
        _display_rule("HEADER:content-security-policy")
        == "Missing CSP Header"
    )
    assert (
        _display_rule("HEADER:strict-transport-security")
        == "Missing HSTS Header"
    )


def test_display_rule_csrf():
    assert _display_rule("CSRF:missing-token") == "Missing CSRF Token"


def test_display_rule_cookie():
    assert (
        _display_rule("COOKIE:missing-secure:session")
        == "Insecure Cookie (missing secure)"
    )


def test_display_rule_login_sqli():
    assert (
        _display_rule("LOGIN-SQLI:auth-bypass")
        == "Login SQL Injection"
    )


def test_display_rule_open_redirect():
    assert _display_rule("OPEN-REDIRECT:url") == "Open Redirect (url)"


def test_display_rule_dast_confirmed():
    assert _display_rule("DAST:XSS-CONFIRMED") == "XSS"


def test_display_rule_empty_returns_default():
    assert _display_rule("") == "Finding"
    assert _display_rule(None) == "Finding"


# ====================================================================
# Location
# ====================================================================
def test_location_uses_field_name():
    f = Finding(field_name="query", rule_id="DAST:XSS-CONFIRMED")
    assert _resolve_location(f) == "form field 'query'"


def test_location_header_fallback():
    f = Finding(rule_id="HEADER:content-security-policy",
                category="Missing Header")
    assert _resolve_location(f) == "HTTP Response Headers"


def test_location_unknown_returns_dash():
    f = Finding(rule_id="SOMETHING:else")
    assert _resolve_location(f) == "-"


# ====================================================================
# CVSS
# ====================================================================
def test_cvss_lookup():
    assert _cvss_for(Finding(cwe=["CWE-79"])) == "6.1"
    assert _cvss_for(Finding(cwe=["CWE-89"])) == "9.8"
    assert _cvss_for(Finding(cwe=["CWE-9999"])) == "-"
    assert _cvss_for(Finding()) == "-"


# ====================================================================
# PNG validation
# ====================================================================
def test_valid_png_rejects_none_and_empty():
    assert _valid_png(None) is None
    assert _valid_png("") is None


def test_valid_png_rejects_garbage():
    assert _valid_png("bm90IGEgcG5n") is None


def test_valid_png_rejects_magic_only():
    import base64
    fake = b"\x89PNG\r\n\x1a\n" + b"\x00" * 9000
    assert _valid_png(base64.b64encode(fake).decode()) is None


def test_valid_png_rejects_uniform_image():
    import base64
    import io
    from PIL import Image

    img = Image.new("RGB", (200, 200), color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode()
    assert _valid_png(b64) is None


def test_valid_png_accepts_real_image():
    """A real, structured PNG must pass validation.

    Uses large-scale color blocks (like a UI screenshot) plus
    small noise to defeat compression below the 8 KB floor.
    """
    import base64
    import io
    import random
    from PIL import Image, ImageDraw

    random.seed(42)
    img = Image.new("RGB", (800, 600), color="white")
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, 800, 80], fill="navy")
    draw.rectangle([0, 80, 200, 600], fill="lightgray")
    draw.rectangle([240, 120, 760, 240], fill="darkblue")
    draw.rectangle([240, 280, 760, 400], fill="orange")
    draw.rectangle([240, 440, 760, 560], fill="green")

    pixels = img.load()
    for _ in range(5000):
        x = random.randint(0, 799)
        y = random.randint(0, 599)
        pixels[x, y] = (
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255),
        )

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw = buf.getvalue()
    b64 = base64.b64encode(raw).decode()

    assert len(raw) >= 8_000, (
        f"test fixture too small to exercise size check: {len(raw)} bytes"
    )
    assert _valid_png(b64) is not None