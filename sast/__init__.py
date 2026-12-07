"""Static Application Security Testing package.

Pipeline:
  Phase 1  - Semgrep       (SAST findings)
  Phase 1b - Trivy         (SCA + Secrets findings)
  Phase 2  - LLM triage    (Ollama)
  Phase 3  - PDF + JSON    (ReportLab)
"""
from .orchestrator import SastOrchestrator

__all__ = ["SastOrchestrator"]