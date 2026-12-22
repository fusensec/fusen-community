import inspect
import re
import main

def test_llm_warning_not_incomplete():
    w=["LLM triage unavailable or disabled: evidence-only","Semgrep unavailable: x","Trivy failed: y"]
    inc=main._incomplete_warnings(w)
    assert inc==["Semgrep unavailable: x","Trivy failed: y"]

def test_sanitizer_called_before_httpx_import():
    src=inspect.getsource(main)
    assert src.index("_sanitize_no_proxy(os.environ") < src.index("import httpx")
    assert main._sanitize_no_proxy("localhost,[::1]")=="localhost,::1"

def test_orchestrator_uses_output_base_when_pdf_off():
    src=Path("sast/orchestrator.py").read_text() if False else open("sast/orchestrator.py").read()
    assert "SAST_OUTPUT_EXIT_NOPROXY" in src
    assert "pdf_path = output_pdf" in src

def test_dast_exact_sarif_param():
    from dast.scanner import DastScanner
    sig=inspect.signature(DastScanner.scan)
    assert sig.parameters["write_sarif"].default is None
    src=inspect.getsource(main)
    assert re.search(r"write_sarif\s*=\s*['\"]sarif['\"]\s+in\s+formats", src)
