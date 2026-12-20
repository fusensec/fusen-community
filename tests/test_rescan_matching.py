import sys, types
for _m in ("redis","rq"):
    sys.modules.setdefault(_m, types.ModuleType(_m))
"""Rescan/baseline matching must ignore line shifts, count duplicates."""
from collections import Counter
from types import SimpleNamespace

from cloud.worker.runner import _finding_key, _match_rescan
from core.models import Finding
from sast.baseline import apply_baseline, fingerprint


def row(rule="rule-a", path="app.py", line=10, source="SAST", **kw):
    return SimpleNamespace(
        source=source, rule_id=rule, file_path=path, start_line=line,
        url=kw.get("url", ""), field_name=kw.get("field_name", ""),
    )


def test_line_shift_is_persisting_not_new_and_fixed():
    prev = [row(line=24), row(rule="rule-b", line=26)]
    curr = [row(line=25), row(rule="rule-b", line=27)]  # shifted +1
    new, fixed = _match_rescan(curr, prev)
    assert new == 0
    assert fixed == []


def test_duplicate_same_rule_one_fixed_one_persists():
    prev = [row(line=10), row(line=20)]       # 2x same rule/file
    curr = [row(line=15)]                     # one fixed, one moved
    new, fixed = _match_rescan(curr, prev)
    assert new == 0
    assert len(fixed) == 1


def test_duplicate_same_rule_one_added_is_new():
    prev = [row(line=10)]
    curr = [row(line=10), row(line=30)]
    new, fixed = _match_rescan(curr, prev)
    assert new == 1
    assert fixed == []


def test_fixed_and_new():
    prev = [row(rule="old"), row(rule="keep", line=5)]
    curr = [row(rule="keep", line=99), row(rule="brand-new")]
    new, fixed = _match_rescan(curr, prev)
    assert new == 1
    assert [f.rule_id for f in fixed] == ["old"]


def test_key_excludes_line_and_normalizes_path():
    assert _finding_key(row(line=1)) == _finding_key(row(line=999))
    assert _finding_key(row(path="./app.py")) == _finding_key(row(path="app.py"))


def _finding(line):
    f = Finding()
    f.rule_id = "rule-a"
    f.file_path = "app.py"
    f.start_line = line
    f.code_snippet = "eval(x)"
    return f


def test_baseline_ignores_line_shift():
    base = Counter({fingerprint(_finding(10)): 1})
    new, suppressed = apply_baseline([_finding(42)], base)
    assert new == []
    assert len(suppressed) == 1


def test_baseline_counts_duplicates():
    # Baseline accepted ONE occurrence; a second identical finding
    # is new, not silently suppressed.
    base = Counter({fingerprint(_finding(10)): 1})
    new, suppressed = apply_baseline([_finding(10), _finding(20)], base)
    assert len(suppressed) == 1
    assert len(new) == 1
