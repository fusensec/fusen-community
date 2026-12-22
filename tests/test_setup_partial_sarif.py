"""Setup partial-failure + SAST format/count helpers."""
import main

def test_setup_continues_after_failure():
    ran=[]
    steps=[("a",lambda: ran.append("a") or 0),
           ("chromium",lambda: ran.append("chromium") or 1),
           ("trivy",lambda: ran.append("trivy") or 0)]
    assert main._run_setup_steps(steps)==["chromium"]
    assert ran==["a","chromium","trivy"]

def test_setup_exception_continues():
    def boom(): raise RuntimeError("download closed")
    steps=[("chromium",boom),("gitleaks",lambda: 0)]
    assert main._run_setup_steps(steps)==["chromium"]

def test_sast_format_flags_exact():
    assert main._sast_format_flags({"json","sarif"})=={
        "write_pdf":False,"write_json":True,"write_sarif":True}
    assert main._sast_format_flags({"pdf"})["write_sarif"] is False
    assert main._sast_format_flags(None)["write_pdf"] is True

def test_incomplete_warnings_detected():
    w=["Trivy unavailable: not found","Gitleaks unavailable: x","note"]
    assert len(main._incomplete_warnings(w))==2
    assert main._incomplete_warnings([])==[]
