"""Small helpers used by both PDF report generators."""
from __future__ import annotations

import base64
import html
import io
from typing import Optional

from shared.verdict_policy import is_honest


def escape_html(text: object) -> str:
    """HTML-escape a value, coercing to string."""
    return html.escape(str(text if text is not None else ""))


def decode_base64_image(data: Optional[str]) -> Optional[bytes]:
    """Decode a base64 screenshot. Returns None on invalid input."""
    if not data:
        return None
    try:
        return base64.b64decode(data)
    except Exception:
        return None


def image_stream(data: Optional[str]) -> Optional[io.BytesIO]:
    """Wrap a base64 image in a stream suitable for ReportLab."""
    raw = decode_base64_image(data)
    if raw is None:
        return None
    return io.BytesIO(raw)


def public_engine_label(llm_provider: str) -> str:
    """Return a public-facing engine label for reports.

    In honest mode the real provider/model string is shown: hiding
    the analysis engine undermines report trust, so readers must be
    able to see which LLM produced the analysis. Conservative mode
    retains the legacy label that strips vendor/model names.
    """
    if is_honest():
        return str(llm_provider or "").strip() or "Unknown"
    s = str(llm_provider or "").strip().lower()
    if (
        not s
        or "none" in s
        or "unavailable" in s
        or "disabled" in s
    ):
        return "AI-assisted triage (unavailable)"
    return "AI-assisted triage"