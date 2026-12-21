"""Archive-root rename must not resolve+reopen persisting findings."""
from types import SimpleNamespace
from shared.rescan_matching import finding_key, match_rescan, normalize_path

def row(rule="path-traversal", path="fusen-test-app-vuln/app.py", line=24):
    return SimpleNamespace(source="SAST", rule_id=rule, file_path=path,
                           start_line=line, url="", field_name="")

def test_renamed_archive_root_persists():
    prev=[row(), row("debug","fusen-test-app-vuln/app.py",26)]
    curr=[row(path="fusen-test-app-fixed/app.py",line=25),
          row("debug","fusen-test-app-fixed/app.py",27)]
    new,fixed=match_rescan(curr,prev)
    assert new==0 and fixed==[]

def test_plain_renamed_root_persists():
    new,fixed=match_rescan([row(path="myapp2/app.py")],[row(path="myapp/app.py")])
    assert new==0 and fixed==[]

def test_distinct_subdirs_not_matched():
    prev=[row(path="src/app.py"), row(path="lib/app.py")]
    curr=[row(path="src/app.py")]
    new,fixed=match_rescan(curr,prev)
    assert new==0 and len(fixed)==1
    assert finding_key(row(path="src/app.py"))!=finding_key(row(path="lib/app.py"))

def test_duplicates_counted():
    prev=[row(),row(line=30)]
    curr=[row(path="fusen-test-app-fixed/app.py")]
    new,fixed=match_rescan(curr,prev)
    assert new==0 and len(fixed)==1

def test_normalize_keeps_subpath():
    assert normalize_path("dvpwa-master/src/app.py")=="src/app.py"
    assert normalize_path("./app.py")=="app.py"
