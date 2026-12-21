"""Persisting findings pair up; duplicates counted (multiset)."""
from types import SimpleNamespace
from shared.rescan_matching import plan_rescan

def row(rule="path-traversal", path="fusen-test-app-vuln/app.py", line=24):
    return SimpleNamespace(source="SAST", rule_id=rule, file_path=path,
                           start_line=line, url="", field_name="")

def test_persisting_pairs_not_new():
    prev = [row(), row("debug", line=26), row("sqli", line=10)]
    curr = [row(path="fusen-test-app-fixed/app.py", line=25),
            row("debug", "fusen-test-app-fixed/app.py", 27)]
    plan = plan_rescan(curr, prev)
    assert len(plan["persisting"]) == 2
    assert len(plan["fixed"]) == 1 and plan["fixed"][0].rule_id == "sqli"
    assert plan["new"] == []

def test_duplicate_persisting_counted():
    prev = [row(), row(line=30)]
    curr = [row(path="fusen-test-app-fixed/app.py")]
    plan = plan_rescan(curr, prev)
    assert len(plan["persisting"]) == 1 and len(plan["fixed"]) == 1

def test_new_finding():
    plan = plan_rescan([row("xss")], [row()])
    assert len(plan["new"]) == 1 and len(plan["fixed"]) == 1
