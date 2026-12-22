"""No-Ollama export + report output paths."""
import main
from core.models import Finding, ScanSummary
from sast.orchestrator import SastOrchestrator

def _summary(findings):
    s=ScanSummary(target="x",scan_type="SAST",scan_date="2026-12-22",findings=findings)
    s.recompute_counts(); return s

def _orch(include_fp=False):
    o=object.__new__(SastOrchestrator)
    class C: report_include_false_positives=include_fp
    o.config=C(); return o

def test_evidence_only_uncertain_exported():
    f=Finding(rule_id="r",severity="HIGH",verdict="UNCERTAIN",confidence="UNKNOWN")
    assert _orch()._findings_for_machine_export(_summary([f]))==[f]

def test_false_positive_filtered_unless_include_fp():
    f=Finding(rule_id="r",severity="HIGH",verdict="FALSE_POSITIVE")
    assert _orch()._findings_for_machine_export(_summary([f]))==[]
    assert _orch(True)._findings_for_machine_export(_summary([f]))==[f]

def test_report_base_file_and_dir(tmp_path):
    assert main._report_base(str(tmp_path/"out.pdf"),"sast")==tmp_path/"out"
    assert main._report_base(str(tmp_path)+"/","sast")==tmp_path/"sast"
    assert main._report_base(str(tmp_path),"dast")==tmp_path/"dast"
    assert main._report_base(None,"sast").parent==main.Path("./reports")

def test_report_paths_formats(tmp_path):
    ps=main._report_paths(tmp_path/"r",{"json","sarif"})
    assert [p.suffix for p in ps]==[".json",".sarif"]

def test_no_proxy_ipv6_bare():
    assert main._sanitize_no_proxy("localhost,::1")=="localhost,::1"
    assert main._sanitize_no_proxy("localhost,[::1]")=="localhost,::1"
