"""Pure scoring functions for correlation.

No DB, no LLM, no I/O. Takes Finding dataclass objects and returns
integer scores plus the signal dict that justified them.

Weights and thresholds are tuned empirically. Do not change without
re-running the correlation test suite (tests/test_correlation.py).
"""
from __future__ import annotations

import re
from typing import Optional

from core.models import Finding


# --------------------------------------------------------------------
# Weights
# --------------------------------------------------------------------
W_CWE_EXACT = 40
W_CWE_FAMILY = 15
W_ROUTE = 25
W_FIELD = 20
W_LLM_MAX = 30
THRESHOLD = 70
LLM_LOWER = 40    # below this, don't bother the LLM
LLM_UPPER = 70    # at or above this, we already merge

_CWE_FAMILIES: dict[str, set[str]] = {
    "injection": {
        "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-90",
        "CWE-94", "CWE-95", "CWE-96", "CWE-97", "CWE-98",
        "CWE-564", "CWE-643", "CWE-917", "CWE-943",
    },
    "path": {
        "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-98",
        "CWE-434",
    },
    "crypto": {
        "CWE-327", "CWE-328", "CWE-330", "CWE-338",
        "CWE-759", "CWE-760", "CWE-916",
    },
    "auth": {
        "CWE-287", "CWE-306", "CWE-307", "CWE-384",
        "CWE-521", "CWE-798", "CWE-862",
    },
}

_SEVERITY_RANK = {
    "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2,
    "LOW": 1, "INFO": 0, "UNKNOWN": 0,
}

_ROUTE_STOPWORDS = {
    "src", "main", "java", "com", "org", "net", "io",
    "app", "apps", "lib", "libs", "modules", "internal",
    "controllers", "controller", "services", "service",
    "handlers", "handler", "resources", "resource",
    "api", "v1", "v2", "www",
    "html", "htm", "php", "jsp", "aspx", "jspx",
    "index", "default",
}


# --------------------------------------------------------------------
# CWE scoring
# --------------------------------------------------------------------
def _cwe_set(f: Finding) -> set[str]:
    return {str(c).upper().strip() for c in (f.cwe or []) if c}


def _family_of(cwe: str) -> Optional[str]:
    for family, members in _CWE_FAMILIES.items():
        if cwe in members:
            return family
    return None


def cwe_score(s: Finding, d: Finding) -> tuple[int, dict]:
    sc, dc = _cwe_set(s), _cwe_set(d)
    if not sc or not dc:
        return 0, {}

    exact = sc & dc
    if exact:
        return W_CWE_EXACT, {"cwe_exact": sorted(exact)}

    s_fams = {_family_of(c) for c in sc if _family_of(c)}
    d_fams = {_family_of(c) for c in dc if _family_of(c)}
    shared = s_fams & d_fams
    if shared:
        return W_CWE_FAMILY, {"cwe_family": sorted(f for f in shared if f)}

    return 0, {}


# --------------------------------------------------------------------
# Route scoring
# --------------------------------------------------------------------
def _tokens_from_path(path: Optional[str]) -> set[str]:
    if not path:
        return set()
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"\.[a-zA-Z0-9]+$", "", name)
    parts = re.split(r"[_\.\-]+|(?<=[a-z])(?=[A-Z])", name)
    out: set[str] = set()
    for p in parts:
        p = p.lower().strip()
        if p and p not in _ROUTE_STOPWORDS and len(p) > 2:
            out.add(p)
    return out


def _tokens_from_url(url: Optional[str]) -> set[str]:
    if not url:
        return set()
    try:
        from urllib.parse import urlparse
        p = urlparse(url)
    except Exception:
        return set()
    segments = [s for s in (p.path or "").split("/") if s]
    out: set[str] = set()
    for seg in segments:
        seg = re.sub(r"\.[a-zA-Z0-9]+$", "", seg).lower()
        if seg and seg not in _ROUTE_STOPWORDS and len(seg) > 2:
            out.add(seg)
    return out


def route_score(s: Finding, d: Finding) -> tuple[int, dict]:
    s_tokens = _tokens_from_path(s.file_path)
    d_tokens = _tokens_from_url(d.url)
    if not s_tokens or not d_tokens:
        return 0, {}

    hits: set[str] = set()
    for st in s_tokens:
        for dt in d_tokens:
            if st == dt or st in dt or dt in st:
                hits.add(f"{st}~{dt}")
    if hits:
        return W_ROUTE, {"route_matches": sorted(hits)}
    return 0, {}


# --------------------------------------------------------------------
# Field name scoring
# --------------------------------------------------------------------
def field_score(s: Finding, d: Finding) -> tuple[int, dict]:
    if not d.field_name:
        return 0, {}
    fname = str(d.field_name).lower().strip()
    if not fname or len(fname) < 3:
        return 0, {}

    haystack = " ".join(filter(None, [
        s.code_snippet or "",
        s.evidence or "",
        s.description or "",
    ])).lower()
    if not haystack:
        return 0, {}

    if re.search(rf"\b{re.escape(fname)}\b", haystack):
        return W_FIELD, {"field_in_code": fname}
    return 0, {}


# --------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------
def max_severity(a: str, b: str) -> str:
    ra = _SEVERITY_RANK.get((a or "").upper(), 0)
    rb = _SEVERITY_RANK.get((b or "").upper(), 0)
    return a if ra >= rb else b


def clean_rule_name(rule_id: str) -> str:
    name = rule_id or ""
    for prefix in ("DAST:", "SAST:", "SCA:", "SECRET:"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    name = name.replace("-CONFIRMED", "")
    name = name.replace("_", " ").replace("-", " ").strip()
    return name[:200] or rule_id


def combine_descriptions(s: Finding, d: Finding) -> str:
    s_desc = (s.description or "").strip()
    d_desc = (d.description or "").strip()

    parts: list[str] = []
    parts.append(
        "This vulnerability was confirmed by both static and dynamic "
        "analysis."
    )
    if s_desc:
        parts.append(f"Static analysis: {s_desc}")
    if d_desc:
        parts.append(f"Dynamic analysis: {d_desc}")

    loc = ""
    if s.file_path:
        loc = f"{s.file_path}:{s.start_line or 0}"
    if d.url:
        loc = (loc + " · " if loc else "") + d.url

    if loc:
        parts.append(f"Evidence: {loc}")

    return "\n\n".join(parts)[:4000]


def combine_mitigations(s: Finding, d: Finding) -> str:
    mit = (s.mitigation or "").strip() or (d.mitigation or "").strip()
    return mit[:4000]
# --------------------------------------------------------------------
# Backward-compat aliases
# --------------------------------------------------------------------
# The original correlation_service exposed these with a leading
# underscore. Keep the names working so older tests and any external
# callers keep functioning.
_cwe_score = cwe_score
_route_score = route_score
_field_score = field_score