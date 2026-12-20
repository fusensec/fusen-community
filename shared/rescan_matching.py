"""Rescan finding matching: line-stable, duplicate-aware.

No heavy imports (no rq/redis/sqlalchemy) so CLI, worker and tests
can all import this safely.
"""
from __future__ import annotations

from collections import Counter


def finding_key(f) -> tuple:
    """Stable identity for matching a finding across two scans.

    Deliberately excludes start_line: fixing one issue shifts the
    lines below it, and a persisting finding must not show up as
    both New and Fixed just because it moved. Duplicate findings
    with the same key (same rule, same file) are distinguished by
    count via multiset matching in match_rescan, not by line.
    """
    source = str(getattr(f, "source", "") or "").upper()
    rule = str(getattr(f, "rule_id", "") or "")
    if source == "DAST":
        return (
            source, rule,
            str(getattr(f, "url", "") or ""),
            str(getattr(f, "field_name", "") or ""),
        )
    path = str(getattr(f, "file_path", "") or "").replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return (source, rule, path)


def match_rescan(current_rows, previous_rows) -> tuple[int, list]:
    """Multiset-match current findings against previous OPEN findings.

    Returns (new_count, fixed_rows). Each previous finding consumes
    at most one current finding with the same key, so if a file had
    two same-rule findings and one was fixed, exactly one previous
    row is reported fixed and the other persists.
    """
    remaining = Counter(finding_key(f) for f in current_rows)
    fixed_rows = []
    for f in previous_rows:
        key = finding_key(f)
        if remaining[key] > 0:
            remaining[key] -= 1
        else:
            fixed_rows.append(f)
    return sum(remaining.values()), fixed_rows


# Back-compat aliases (runner historically used private names)
_finding_key = finding_key
_match_rescan = match_rescan
