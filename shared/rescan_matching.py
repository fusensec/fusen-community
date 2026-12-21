"""Line-stable, archive-root-stable rescan matching.

Identity excludes start_line (fixes shift lines) and the archive
top-level folder (rescanning fusen-test-app-fixed/ after
fusen-test-app-vuln/ must keep persisting findings OPEN, not
RESOLVED + new OPEN). Distinct subpaths stay distinct:
src/app.py != lib/app.py. Duplicates distinguished by count
(multiset matching).
"""
from collections import Counter

# First segments that are real source layout, never archive roots.
_SOURCE_ROOTS = {
    "src", "lib", "app", "apps", "pkg", "internal", "cmd", "test",
    "tests", "spec", "core", "shared", "cloud", "dast", "sast",
    "web", "api", "server", "client", "backend", "frontend",
    "components", "pages", "services", "utils", "models",
}


def _parts(path):
    p = str(path or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    # Strip worker extraction prefixes: .../work/src/<root>/...
    for marker in ("work/src", "src-extracted", "extracted"):
        if marker in "/".join(parts):
            idx = "/".join(parts).index(marker)
            parts = "/".join(parts)[idx + len(marker):].lstrip("/").split("/")
            parts = [s for s in parts if s]
            break
    return parts


def _looks_like_archive_root(seg):
    if seg.lower() in _SOURCE_ROOTS:
        return False
    # Archive roots from zips/GitHub: name-version, name-master,
    # name_fixed, name.v1 ... Plain names handled in match_rescan
    # via the shared-root comparison between the two scans.
    return any(c in seg for c in "-_.") or any(c.isdigit() for c in seg)


def normalize_path(path, strip_root=False):
    parts = _parts(path)
    if len(parts) >= 2 and (strip_root or _looks_like_archive_root(parts[0])):
        if parts[0].lower() not in _SOURCE_ROOTS:
            parts = parts[1:]
    return "/".join(parts)


def _key(f, strip_root=False):
    source = str(getattr(f, "source", "") or "").upper()
    rule = str(getattr(f, "rule_id", "") or "")
    if source == "DAST":
        return (source, rule,
                str(getattr(f, "url", "") or ""),
                str(getattr(f, "field_name", "") or ""))
    return (source, rule,
            normalize_path(getattr(f, "file_path", ""), strip_root))


def finding_key(f):
    return _key(f)


def _shared_root(rows):
    roots = set()
    for f in rows:
        if str(getattr(f, "source", "") or "").upper() == "DAST":
            continue
        parts = _parts(getattr(f, "file_path", ""))
        if len(parts) >= 2:
            roots.add(parts[0])
        elif parts:
            return None
    return roots.pop() if len(roots) == 1 else None


def match_rescan(current_rows, previous_rows):
    """Return (new_count, fixed_rows), multiset semantics."""
    prev_root, curr_root = _shared_root(previous_rows), _shared_root(current_rows)
    # Renamed plain archive root (myapp/ -> myapp2/): strip both.
    # Known source roots (src/ vs lib/) are never stripped here.
    strip = bool(prev_root and curr_root and prev_root != curr_root
                 and prev_root.lower() not in _SOURCE_ROOTS
                 and curr_root.lower() not in _SOURCE_ROOTS)
    remaining = Counter(_key(f, strip) for f in current_rows)
    fixed = []
    for f in previous_rows:
        k = _key(f, strip)
        if remaining[k] > 0:
            remaining[k] -= 1
        else:
            fixed.append(f)
    return sum(remaining.values()), fixed


# Back-compat private aliases (runner/test imports).
_finding_key = finding_key
_match_rescan = match_rescan


def plan_rescan(current_rows, previous_rows):
    """Pair current findings with previous OPEN findings (multiset).

    Returns dict(new=[current...], fixed=[previous...],
    persisting=[(previous, current), ...]). Line numbers and archive
    root folder are ignored, same identity as match_rescan.
    """
    prev_root = _shared_root(previous_rows)
    curr_root = _shared_root(current_rows)
    strip = bool(prev_root and curr_root and prev_root != curr_root
                 and prev_root.lower() not in _SOURCE_ROOTS
                 and curr_root.lower() not in _SOURCE_ROOTS)
    pool = {}
    for f in current_rows:
        pool.setdefault(_key(f, strip), []).append(f)
    persisting, fixed = [], []
    for f in previous_rows:
        bucket = pool.get(_key(f, strip))
        if bucket:
            persisting.append((f, bucket.pop(0)))
        else:
            fixed.append(f)
    new = [f for bucket in pool.values() for f in bucket]
    return {"new": new, "fixed": fixed, "persisting": persisting}
