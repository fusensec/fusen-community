"""Shared text-cleaning helpers."""
from __future__ import annotations

import re

_MULTI_WORD_LABELS = (
    "Exploitation Steps", "Exploitation Step",
    "Triage reasoning",
    "Vulnerable code", "Suggested patch", "Code patch",
    "Primary URL",
)

_SINGLE_WORD_LABELS = (
    "Description", "Evidence", "Finding",
    "Remediation", "Remedy", "Fix", "Solution", "Recommendation",
    "Steps", "Step",
    "Payload", "Impact", "Reasoning",
    "URL",
)

_LABELS = _MULTI_WORD_LABELS + _SINGLE_WORD_LABELS

_STEP_PREFIX = re.compile(r"^\d+\s*[:.\-]\s*")

_STRIP_CHARS = (
    " \t\r\n"
    ":.-"
    "\u2013"  # en dash
    "\u2014"  # em dash
    "\u00a0"  # non-breaking space
    "\u202f"  # narrow no-break space
    "\u2009"  # thin space
    "\u2007"  # figure space
)


def _strip_one_label(out: str) -> str:
    for label in _MULTI_WORD_LABELS:
        if out.startswith(label):
            return out[len(label):].lstrip(_STRIP_CHARS)
    for label in _SINGLE_WORD_LABELS:
        if not out.startswith(label):
            continue
        rest = out[len(label):]
        stripped = rest.lstrip(_STRIP_CHARS)
        if not stripped:
            return ""
        if not stripped[0].islower():
            return stripped
    return out


def strip_section_labels(text: str) -> str:
    """Remove leading section labels. Loops until the string stabilises."""
    if not text:
        return ""
    out = str(text).lstrip(_STRIP_CHARS)

    prev = None
    for _ in range(6):
        prev = out
        out = _strip_one_label(out)
        if out == prev:
            break

    for _ in range(4):
        lines = out.split("\n")
        if len(lines) <= 1:
            break
        first = lines[0].strip().rstrip(":")
        if first in _LABELS:
            out = "\n".join(lines[1:]).lstrip(_STRIP_CHARS)
        else:
            break

    out = _STEP_PREFIX.sub("", out)
    return out.strip()


# ====================================================================
# LaTeX cleaning — for prose only
# ====================================================================
def clean_latex(text: str) -> str:
    """Strip LaTeX and Markdown artifacts from LLM prose output.
    
    Extremely aggressive to prevent math formatting from leaking
    into the PDF.
    """
    if not text:
        return ""
    out = str(text)

    # 1. Strip Markdown headers (e.g., "### 4.5 XHR:SSTI")
    out = re.sub(r"^#+\s*", "", out, flags=re.MULTILINE)
    
    # 2. Strip markdown code blocks and backticks
    out = out.replace("\\`", "`")
    out = re.sub(r"^\s*```[a-zA-Z]*\s*$", "", out, flags=re.MULTILINE)
    out = out.replace("```", "")

    # 3. Remove math delimiters: \( \) \[ \]
    out = out.replace(r"\(", "").replace(r"\)", "")
    out = out.replace(r"\[", "").replace(r"\]", "")
    
    # 4. Replace common latex arrows with text arrows
    out = out.replace(r"\rightarrow", "->").replace(r"\to", "->")
    out = out.replace(r"^{*}", "*").replace(r"^{}", "")
    
    # 5. Remove all remaining latex commands (e.g. \text, \texttt)
    out = re.sub(r"\\[a-zA-Z]+", "", out)
    
    # 6. Remove escaped punctuation (e.g. \* \_ \#)
    out = re.sub(r"\\([*_#&%$~^])", r"\1", out)
    
    # 7. Remove any remaining backslashes
    out = out.replace("\\", "")
    
    # 8. Collapse excessive spaces
    out = re.sub(r"[ \t]{2,}", " ", out)
    
    return out.strip()


def clean_text(text: str) -> str:
    """Strip section labels then LaTeX artifacts from prose."""
    return clean_latex(strip_section_labels(text or ""))


# ====================================================================
# Code cleaning — preserve $ * and other syntax-significant characters
# ====================================================================
def clean_code(text: str) -> str:
    """Strip only Markdown fences from code. Preserves everything else."""
    if not text:
        return ""
    out = str(text)
    out = out.replace("\\`", "`")
    out = re.sub(r"^\s*```[a-zA-Z]*\s*$", "", out, flags=re.MULTILINE)
    out = out.replace("```", "")
    return out.strip()


def clean_evidence(text: str) -> str:
    cleaned = clean_latex(strip_section_labels(text or ""))
    changed = True
    while changed:
        changed = False
        for prefix in (
            "Evidence", "Description", "Finding",
            "Payload", "Impact", "Primary URL", "URL",
        ):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix):].lstrip(
                    " \t:.-\u2013\u2014\u00a0"
                )
                changed = True
    return cleaned.strip()


def clean_url(url: str) -> str:
    if not url:
        return ""
    u = str(url).strip()
    changed = True
    while changed:
        changed = False
        for prefix in ("Primary URL", "URL", "Primary"):
            if u.startswith(prefix):
                u = u[len(prefix):].lstrip(
                    ":.-\u2013\u2014 \t\u00a0"
                )
                changed = True
    return u


_FIX_PHP_SIGIL = re.compile(
    r"\bs("
    r"mysql|mysqli|pdo|conn|connection|stmt|statement|result|row|"
    r"user|username|pass|password|pwd|target|plugin|sql|query|"
    r"input|data|value|key|name|email|request|response|_GET|_POST|"
    r"_REQUEST|_SESSION|_COOKIE|_SERVER|_FILES|_ENV"
    r")\b"
)


def fix_php_sigil(text: str) -> str:
    if not text:
        return ""
    return _FIX_PHP_SIGIL.sub(r"$\1", str(text))