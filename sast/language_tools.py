"""Which extra SAST tools to run for each detected language.

Semgrep is the baseline and runs on everything. The tools listed
here run *in addition* when their language is present. This keeps
scans fast on single-language targets (a Python-only repo does not
invoke gosec or Brakeman) while adding depth on polyglot repos.

Adding a new tool
-----------------
1. Write a runner under ``sast/runners/`` that returns ``Finding``
   objects.
2. Add an entry to ``LANGUAGE_TOOLS`` below.
3. Wire the runner into ``SastOrchestrator._phase_runners``.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import List

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ToolSpec:
    """One SAST tool tied to a language."""
    name: str               # Short identifier (used in log lines)
    language: str           # Language the tool covers
    runner_module: str      # e.g. "sast.runners.bandit_runner"
    runner_class: str       # e.g. "BanditRunner"
    enable_flag: str        # Config flag to disable this tool


# ====================================================================
# Registry
# ====================================================================
LANGUAGE_TOOLS: List[ToolSpec] = [
    # Community runs only the baseline: Semgrep, Trivy and Gitleaks.
    # Extra language-specific engines belong to Enterprise / Trial.
]


def tools_for_languages(
    languages: set[str], config,
) -> List[ToolSpec]:
    """Return ToolSpecs whose language is present and whose enable
    flag is true on ``config``."""
    out: List[ToolSpec] = []
    for spec in LANGUAGE_TOOLS:
        if spec.language not in languages:
            continue
        if not bool(getattr(config, spec.enable_flag, True)):
            logger.debug(
                "SAST multi-tool: %s disabled by config", spec.name,
            )
            continue
        out.append(spec)
    return out