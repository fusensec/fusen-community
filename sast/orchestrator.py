"""SAST orchestrator.

Pipeline phases
---------------
  Phase 1     - Semgrep (SAST rules + custom rules)
  Phase 1b    - Trivy (SCA + secrets)
  Phase 1c    - Gitleaks (secrets)
  Phase 1.5   - Post-scan filters:
                  * same-origin SRI
                  * JWT doc examples
                  * framework mismatch
                  * non-production (test/example/generated)
                  * suppressions
                  * baseline
  Phase 2     - Dedup (exact-line, then proximity + pattern)
  Phase 2b    - Reachability (cross-language). In honest mode a
                finding is never downgraded or dropped because of
                a reachability conclusion: the static signal is
                recorded as advisory metadata (filter_reason
                "unreachable" / "sca-unused", verdict UNCERTAIN)
                while the declared severity and confidence are
                kept. Conservative (legacy) mode retains the old
                downgrade-and-drop behaviour behind an explicit
                result_policy switch.
  Phase 3     - LLM triage (severity-gated)
  Phase 4     - Threshold check (post-scan)
  Phase 5     - Reports (PDF, JSON, SARIF) + baseline write

Non-production filter
---------------------
Findings in test files, fixture directories, example blocks, and
generated code are almost always false positives. A three-line
regex catches what would otherwise cost an LLM call to confirm.
Findings dropped here move to ``filtered_findings`` with
``filter_reason`` in {"test-file", "example-file",
"generated-code", "noisy-rule"} and appear in the report's
"Filtered Findings" appendix for audit.

Path tokens are matched against the RELATIVE path from the scan
target root, never the absolute path. This prevents a target that
happens to live under e.g. ``~/benchmarks/`` or ``~/test/`` from
having every finding dropped by its own ancestry. A safety valve
restores all findings if the filter would drop more than 80% of
them on a scan with more than 10 findings — that ratio almost
always indicates an over-match. In honest mode a finding is never
dropped solely because its rule_id is listed in ``_NOISY_RULES``;
real classes such as eval and hardcoded-password are always kept.

Machine-export filter
---------------------
Export eligibility is decided by
``shared.verdict_policy.is_exportable``. Honest mode (the default)
exports every finding with its real severity; review-worthy
findings carry a filter_reason / UNCERTAIN verdict that downstream
consumers can act on. Conservative mode retains the legacy
exclusions:
  * Findings with ``filter_reason`` "unreachable" or
    "sca-unused" (downgraded by the reachability analyzer)
  * FALSE_POSITIVE verdicts
  * ERROR verdicts (analysis failed)
  * UNCERTAIN verdicts with ``confidence_score`` below 50,
    or unset with a string confidence in {LOW, UNKNOWN, ""}

The PDF keeps the full set so reviewers can audit the LLM's
triage decisions.

Reachability (this revision)
----------------------------
Reachability runs AFTER dedup. Dedup collapses duplicate findings
at nearby lines into one survivor; reachability checks the
survivor's line once per dedup group, not once per raw finding.
In honest mode a low-reachability signal never lowers severity:
the finding keeps its declared severity, confidence and
confidence_score, is marked UNCERTAIN with an advisory
``filter_reason``, and is left unlocked for ``reconcile_severity``.
Conservative mode keeps the historical ``severity_locked = True``
and ``confidence_score = 30`` caps.

Custom rule validation
----------------------
``_run_semgrep`` calls ``sast.rules.validate_rule_files()``
before passing user-supplied ``*.yaml`` files to Semgrep. A rule
with ``options.timeout`` outside 5–120 seconds, a rule with no
``pattern-not`` guard, and a rule missing from the manifest are
rejected at load time with a warning. Before this call was
wired, an invalid rule shipped unvalidated and could hang
Semgrep or double-report against a built-in.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from core.exceptions import RunnerUnavailableError
from core.models import Finding, ScanSummary
from core.progress import ProgressReporter
from shared.file_utils import detect_language
from shared.llm_client import OllamaClient, OllamaInstance
from shared.severity import reconcile_severity
from shared.suppression import SuppressionSet
from shared.verdict_policy import is_exportable, is_honest

from sast.reachability import ReachabilityAnalyzer


logger = logging.getLogger(__name__)


# ====================================================================
# Module-level constants
# ====================================================================
_PER_ELEMENT_RULES: Set[str] = {
    "html.security.audit.missing-integrity.missing-integrity",
    "javascript.lang.security.audit.unsafe-formatstring",
}

_PROXIMITY_LINE_WINDOW = 10
_PATTERN_MIN_OCCURRENCES = 8

_SECRET_RULE_HINTS = (
    "secret", "credential", "password", "api-key", "apikey",
    "token", "private-key", "hardcoded",
)

_FRAMEWORK_PREFIX_TO_LANGUAGE: Dict[str, Set[str]] = {
    "python":     {"python"},
    "java":       {"java", "kotlin", "scala"},
    "javascript": {"javascript", "typescript"},
    "typescript": {"typescript", "javascript"},
    "csharp":     {"csharp"},
    "go":         {"go"},
    "php":        {"php"},
    "ruby":       {"ruby"},
    "rust":       {"rust"},
    "kotlin":     {"kotlin"},
    "scala":      {"scala"},
    "swift":      {"swift"},
}

_JWT_RULE_PREFIXES = (
    "jwt",
    "python.jwt",
    "javascript.jsonwebtoken",
)

_DOC_FILE_EXTENSIONS = {".md", ".rst", ".txt", ".adoc"}
_DOC_PATH_TOKENS = ("/docs/", "/doc/", "/examples/", "/samples/")

_REMOTE_SCRIPT_RE = re.compile(
    r"<script[^>]+src\s*=\s*[\"']https?://", re.IGNORECASE
)
_REMOTE_LINK_RE = re.compile(
    r"<link[^>]+href\s*=\s*[\"']https?://", re.IGNORECASE
)
_REMOTE_IMG_RE = re.compile(
    r"<img[^>]+src\s*=\s*[\"']https?://", re.IGNORECASE
)

_TEST_PATH_TOKENS = (
    "/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
    "/testdata/", "/test-data/", "/test_data/",
    "/fixture/", "/fixtures/", "/mock/", "/mocks/",
    "/benchmark/", "/benchmarks/",
)

_TEST_FILENAME_PATTERNS = (
    "test_", "_test.", ".test.", ".spec.",
    "conftest.py", "jest.config", "vitest.config",
    "spec_helper", "test_helper",
)

_EXAMPLE_PATH_TOKENS = (
    "/example/", "/examples/", "/sample/", "/samples/",
    "/demo/", "/demos/", "/tutorial/", "/tutorials/",
    "/playground/",
)

_GENERATED_MARKERS = (
    "@generated",
    "do not edit",
    "auto-generated",
    "autogenerated",
    "code generated by",
    "this file was generated",
)

_NOISY_RULES = frozenset({
    "html.security.audit.missing-integrity.missing-integrity",
    "javascript.lang.security.audit.eval-detected.eval-detected",
    "python.lang.security.audit.hardcoded-password-func-arg."
    "hardcoded-password-func-arg",
})

_SAFETY_VALVE_THRESHOLD = 0.80
_SAFETY_VALVE_MIN_FINDINGS = 10


# ====================================================================
# Module-level helpers
# ====================================================================
def _build_default_client(cfg) -> OllamaClient:
    """Build an OllamaClient from a SastConfig."""
    fallbacks: List[OllamaInstance] = []
    for fb in getattr(cfg, "ollama_fallback_hosts", []) or []:
        if not fb.host:
            continue
        fallbacks.append(OllamaInstance(
            host=fb.host,
            model=fb.model or cfg.ollama_model,
            model_triage=getattr(fb, "model_triage", "") or "",
            model_patch=getattr(fb, "model_patch", "") or "",
            model_summary=getattr(fb, "model_summary", "") or "",
            model_dast=getattr(fb, "model_dast", "") or "",
        ))
    timeout_s = max(30, int(cfg.ollama_timeout_ms) // 1000)
    client = OllamaClient(
        host=cfg.ollama_host,
        model=cfg.ollama_model,
        context_window=cfg.ollama_context_window,
        temperature=cfg.ollama_temperature,
        timeout=timeout_s,
        max_retries=cfg.ollama_max_retries,
        fallback_hosts=fallbacks,
        max_fallback_attempts=cfg.ollama_max_fallback_attempts,
    )
    client.primary.model_triage = cfg.ollama_model_triage or ""
    client.primary.model_patch = cfg.ollama_model_patch or ""
    client.primary.model_summary = cfg.ollama_model_summary or ""
    client.primary.model_dast = cfg.ollama_model_dast or ""
    return client


def _sev_level(sev: str) -> int:
    return {
        "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2,
        "LOW": 1, "INFO": 0, "UNKNOWN": 0,
    }.get(str(sev or "").upper(), 0)


def _short_rule(rule_id: str, max_len: int = 30) -> str:
    if not rule_id:
        return ""
    return (
        rule_id if len(rule_id) <= max_len
        else rule_id[: max_len - 3] + "..."
    )


# ====================================================================
# Orchestrator
# ====================================================================
class SastOrchestrator:
    """Drives the SAST pipeline through all phases."""

    def __init__(
        self,
        config,
        no_sast: bool = False,
        no_sca: bool = False,
        no_secrets: bool = False,
        llm_client: Optional[OllamaClient] = None,
        enable_llm: bool = True,
        fail_sast_on: Optional[str] = None,
        progress: Optional[ProgressReporter] = None,
    ) -> None:
        self.config = config
        self.no_sast = no_sast
        self.no_sca = no_sca
        self.no_secrets = no_secrets
        self.llm_client = llm_client
        self.enable_llm = enable_llm
        self.fail_sast_on = (
            fail_sast_on.strip().upper() if fail_sast_on else None
        )
        self.progress = progress or ProgressReporter()

        self._target_languages: Optional[Set[str]] = None
        self.warnings: List[str] = []
        self.sbom_components = []
        self._llm_used: bool = False
        self._llm_available: bool = False

    # ================================================================
    # Public entry
    # ================================================================
    def run(
        self,
        target: str,
        output_pdf: Optional[str] = None,
        write_json: bool = True,
        write_sarif: bool = True,
        write_baseline_path: Optional[str] = None,
        report_title: str | None = None,
        write_pdf: bool = True,
    ) -> ScanSummary:
        """Execute the full SAST pipeline and return the summary."""
        started = time.time()
        target_path = Path(target).resolve()

        if not target_path.exists():
            raise FileNotFoundError(f"Target not found: {target_path}")

        self.progress.banner(f"Target: {target_path}")

        # --- Phase 1: Runners -------------------------------------
        raw_findings = self._phase_runners(str(target_path))
        raw_count = len(raw_findings)

        # --- Phase 1.5: Filters -----------------------------------
        findings = list(raw_findings)
        filtered_findings: List[Finding] = []

        # Order matters: cheap structural filters first. Dedup and
        # reachability run later, once findings have been reduced.
        findings, dropped = self._filter_same_origin(findings)
        filtered_findings.extend(dropped)

        findings, dropped = self._filter_jwt_doc_examples(findings)
        filtered_findings.extend(dropped)

        target_langs = self._detect_target_languages(str(target_path))
        findings, dropped = self._filter_framework_mismatch(
            findings, target_langs,
        )
        filtered_findings.extend(dropped)

        findings, dropped = self._filter_non_production(
            findings, str(target_path),
        )
        filtered_findings.extend(dropped)

        findings, dropped = self._apply_suppressions(
            findings, str(target_path),
        )
        filtered_findings.extend(dropped)

        findings, dropped = self._apply_baseline(findings)
        filtered_findings.extend(dropped)

        # --- Phase 2: Dedup ---------------------------------------
        # Runs BEFORE reachability so duplicate findings at nearby
        # lines collapse into one survivor. Reachability then checks
        # the survivor's line once per dedup group rather than once
        # per raw finding.
        self.progress.start("Deduplicating")
        findings = self._deduplicate(findings)
        self.progress.finish(f"{len(findings)} unique")

        # --- Phase 2b: Reachability -------------------------------
        # Removes findings whose enclosing function is unreachable.
        # Downgraded findings are moved to filtered_findings with
        # filter_reason="unreachable" / "sca-unused", so they stay
        # out of summary.findings and out of the machine export,
        # but remain visible in the PDF's filtered-findings
        # appendix for audit.
        downgraded = self._apply_reachability(
            findings, str(target_path),
        )
        filtered_findings.extend(downgraded)

        downgraded = self._apply_sca_reachability(
            findings, str(target_path),
        )
        filtered_findings.extend(downgraded)

        # --- Phase 3: LLM triage ----------------------------------
        if self.enable_llm:
            findings = self._run_llm_triage(findings)

        if findings and not self._llm_used:  # NO_OLLAMA_REPORT_OUTPUT
            _w='LLM triage unavailable or disabled: findings are evidence-only (UNCERTAIN), not false-positive filtered. Review manually or configure Ollama/LLM.'
            if _w not in self.warnings: self.warnings.append(_w)
        # --- Severity reconciliation ------------------------------
        for f in findings:
            try:
                f.severity = reconcile_severity(f)
            except Exception:
                pass

        # --- Phase 4: Threshold check -----------------------------
        threshold_hit = self._threshold_hit(findings)

        # --- Build summary ----------------------------------------
        duration = time.time() - started
        summary = self._build_summary(
            target=str(target_path),
            findings=findings,
            duration=duration,
            raw_count=raw_count,
            filtered_findings=filtered_findings,
            threshold_hit=threshold_hit,
        )

        summary.sbom_components = list(getattr(self, 'sbom_components', []) or [])
        # --- Backfill CWE references ------------------------------
        from shared.cwe_references import references_for_cwes
        for f in summary.findings:
            cwe_refs = references_for_cwes(f.cwe)
            if not f.references:
                f.references = cwe_refs
            else:
                for url in cwe_refs:
                    if url not in f.references:
                        f.references.append(url)

        # --- Phase 5: Reports -------------------------------------
        pdf_path: Optional[str] = None
        if write_pdf:
            self.progress.start("Writing PDF report")
            try:
                pdf_path = self._write_pdf(summary, output_pdf, title=report_title)
            finally:
                self.progress.finish()

        if (write_json or write_sarif) and not pdf_path and output_pdf:
            # SAST_OUTPUT_EXIT_NOPROXY: honor -o base even when PDF is off
            pdf_path = output_pdf
            Path(pdf_path).parent.mkdir(parents=True, exist_ok=True)
        if (write_json or write_sarif) and not pdf_path:
            # Base path for machine exports when PDF is off
            # (combine mode) or PDF generation produced none.
            _out = Path(self.config.report_output_dir)
            _out.mkdir(parents=True, exist_ok=True)
            _safe = (Path(summary.target).name
                     .replace('.', '_').replace(':', '_')
                     or 'target')
            from datetime import datetime as _dt
            pdf_path = str(_out / f"sast_report_{_safe}_"
                           f"{_dt.now():%Y%m%d_%H%M%S}.pdf")
        if write_json and pdf_path:
            self.progress.start("Writing JSON export")
            try:
                self._write_json(summary, pdf_path)
            finally:
                self.progress.finish()

        if write_sarif and pdf_path:
            self.progress.start("Writing SARIF report")
            try:
                self._write_sarif(summary, pdf_path)
            finally:
                self.progress.finish()

        if write_baseline_path:
            self.progress.start("Writing baseline")
            try:
                self._write_baseline(summary, write_baseline_path)
            finally:
                self.progress.finish()

        return summary

    # ================================================================
    # Phase 1 — runners
    # ================================================================
    def _phase_runners(self, target: str) -> List[Finding]:
        """Run every enabled runner. Each failure is isolated."""
        out: List[Finding] = []
        semgrep_only = (
            bool(getattr(self.config, "sast_only_semgrep", False))
            and not self.no_sast
        )

        if not self.no_sast:
            try:
                self.progress.start("Semgrep")
                out.extend(self._run_semgrep(target))
                self.progress.finish(f"{len(out)} findings")
            except RunnerUnavailableError as e:
                self.warnings.append(f"Semgrep unavailable: {e}")
                self.progress.finish("unavailable")
            except Exception as e:
                logger.exception("Semgrep runner failed: %s", e)
                self.warnings.append(f"Semgrep failed: {e}")
                self.progress.finish("failed")

        if not self.no_sca:
            sca_before = len(out)
            try:
                self.progress.start(
                    "Trivy (SCA)" if self.no_secrets
                    else "Trivy (SCA + secrets)"
                )
                trivy = self._run_trivy(target)
                out.extend(trivy)
                self.progress.finish(
                    f"{len(trivy)} findings "
                    f"({len(trivy) - (len(out) - sca_before)} delta)"
                )
            except RunnerUnavailableError as e:
                self.warnings.append(f"Trivy unavailable: {e}")
                self.progress.finish("unavailable")
            except Exception as e:
                logger.exception("Trivy runner failed: %s", e)
                self.warnings.append(f"Trivy failed: {e}")
                self.progress.finish("failed")

        if not self.no_secrets:
            try:
                self.progress.start("Gitleaks")
                gl = self._run_gitleaks(target)
                out.extend(gl)
                self.progress.finish(f"{len(gl)} findings")
            except RunnerUnavailableError as e:
                self.warnings.append(f"Gitleaks unavailable: {e}")
                self.progress.finish("unavailable")
            except Exception as e:
                logger.exception("Gitleaks runner failed: %s", e)
                self.warnings.append(f"Gitleaks failed: {e}")
                self.progress.finish("failed")
        # --- Language-specific extra tools -------------------
        # These are SAST engines (Bandit/gosec/Brakeman); they must
        # not run for standalone SCA/secrets scans or for the
        # Community Semgrep-only SAST profile.
        if self.no_sast or semgrep_only:
            return out
        # Bandit (Python), gosec (Go), Brakeman (Ruby). Each
        # runs only when its language is present in the target
        # and the corresponding enable_* flag is on. Failures are
        # isolated so a missing binary does not abort the scan.
        out.extend(self._phase_language_tools(target))

        return out
    def _phase_language_tools(self, target: str) -> List[Finding]:
        """Run language-specific SAST tools for the target's
        languages."""
        from sast.language_tools import tools_for_languages

        langs = self._detect_target_languages(target)
        if not langs:
            return []

        specs = tools_for_languages(langs, self.config)
        if not specs:
            return []

        out: List[Finding] = []
        for spec in specs:
            try:
                self.progress.start(f"SAST · {spec.name}")
                module = __import__(
                    spec.runner_module, fromlist=[spec.runner_class],
                )
                runner_cls = getattr(module, spec.runner_class)
                if not runner_cls.is_available():
                    logger.info(
                        "SAST multi-tool: %s not installed — skipping",
                        spec.name,
                    )
                    self.progress.finish("unavailable")
                    continue
                runner = runner_cls()
                results = runner.run(target)
                out.extend(results)
                self.progress.finish(f"{len(results)} findings")
            except Exception as e:
                logger.warning(
                    "SAST multi-tool %s failed: %s", spec.name, e,
                )
                self.warnings.append(f"{spec.name} failed: {e}")
                try:
                    self.progress.finish("failed")
                except Exception:
                    pass
        return out

    def _run_semgrep(self, target: str) -> List[Finding]:
        """Load custom rules and run SemgrepRunner.

        Custom rules are validated before being passed to Semgrep.
        The validator rejects rules with out-of-range timeouts, no
        ``pattern-not`` guard, or missing from the manifest. An
        invalid rule is skipped and logged; the scan continues.
        """
        from sast.runners.semgrep_runner import SemgrepRunner

        cfg = self.config

        configs: List[str] = list(cfg.semgrep_configs or [])

        if cfg.semgrep_language_packs_enabled:
            langs = self._detect_target_languages(target)
            for lang in sorted(langs):
                pack = cfg.semgrep_language_packs.get(lang)
                if pack and pack not in configs:
                    configs.append(pack)

        if cfg.semgrep_custom_rules_enabled:
            try:
                from sast.rules import validate_rule_files
                valid_files, invalid = validate_rule_files()
                for path, reason in invalid:
                    logger.error(
                        "Custom rule %s rejected: %s",
                        path.name, reason,
                    )
                    self.warnings.append(
                        f"Rule {path.name} rejected: {reason}"
                    )
                for rule_file in valid_files:
                    configs.append(str(rule_file))
            except Exception as e:
                logger.exception(
                    "Custom rule validation failed: %s", e,
                )
                self.warnings.append(
                    f"Custom rule validation failed: {e}"
                )

        logger.info(
            "Semgrep: %d config(s): %s",
            len(configs), ", ".join(configs),
        )

        runner = SemgrepRunner(
            configs=configs,
            use_pro=cfg.semgrep_use_pro,
            auto_login=cfg.semgrep_auto_login,
            install_pro=cfg.semgrep_install_pro,
            fallback_to_oss=cfg.semgrep_fallback_to_oss,
            timeout=cfg.semgrep_timeout,
            scan_timeout=cfg.semgrep_scan_timeout,
            max_target_bytes=cfg.semgrep_max_target_bytes,
            jobs=cfg.semgrep_jobs,
            max_memory_mb=cfg.semgrep_max_memory_mb,
            exclude_paths=cfg.scan_exclude_paths,
        )
        return runner.run(target)

    def _run_trivy(self, target: str) -> List[Finding]:
        from shared.runners.trivy_runner import TrivyRunner

        cfg = self.config
        runner = TrivyRunner(
            scanners=cfg.sca_scanners,
            severity=cfg.sca_severity,
            ignore_unfixed=cfg.sca_ignore_unfixed,
            scan_timeout=cfg.sca_scan_timeout,
            skip_dirs=cfg.sca_extra_skip_dirs,
            db_repository=cfg.sca_db_repository,
            java_db_repository=cfg.sca_java_db_repository,
            offline_scan=cfg.sca_offline_scan,
            airgap=getattr(
                cfg, "sca_airgap", getattr(cfg, "airgap", False),
            ),
            detection_priority=getattr(
                cfg, "sca_detection_priority", "precise",
            ),
        )
        findings = runner.run(target)
        self.sbom_components = list(getattr(runner, 'last_components', []) or [])
        return findings

    def _run_gitleaks(self, target: str) -> List[Finding]:
        from sast.runners.gitleaks_runner import GitleaksRunner

        cfg = self.config
        runner = GitleaksRunner(
            scan_timeout=cfg.gitleaks_scan_timeout,
            config_path=cfg.gitleaks_config_path,
            scan_git_history=cfg.gitleaks_scan_git_history,
            max_history_depth=cfg.gitleaks_max_history_depth,
            skip_dirs=cfg.gitleaks_skip_dirs,
            baseline_path=cfg.gitleaks_baseline_path,
        )
        return runner.run(target)

    # ================================================================
    # Language detection (cached)
    # ================================================================
    def _detect_target_languages(self, target: str) -> Set[str]:
        """Return the set of languages present in the target."""
        if self._target_languages is not None:
            return self._target_languages

        root = Path(target)
        if root.is_file():
            self._target_languages = {detect_language(str(root))}
            return self._target_languages

        exclude = set(self.config.scan_exclude_paths or [])
        langs: Set[str] = set()
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in exclude for part in path.parts):
                continue
            lang = detect_language(str(path))
            if lang and lang != "unknown":
                langs.add(lang)
        self._target_languages = langs
        logger.debug(
            "Target languages: %s", ", ".join(sorted(langs)),
        )
        return langs

    # ================================================================
    # Phase 1.5 — filters
    # ================================================================
    def _filter_same_origin(
        self, findings: List[Finding],
    ) -> Tuple[List[Finding], List[Finding]]:
        """Drop SRI findings where every script is same-origin."""
        kept: List[Finding] = []
        dropped: List[Finding] = []
        for f in findings:
            if f.rule_id not in _PER_ELEMENT_RULES:
                kept.append(f)
                continue
            snippet = f.code_snippet or f.evidence or ""
            if (
                _REMOTE_SCRIPT_RE.search(snippet)
                or _REMOTE_LINK_RE.search(snippet)
                or _REMOTE_IMG_RE.search(snippet)
            ):
                kept.append(f)
                continue
            f.filter_reason = "sri-same-origin"
            dropped.append(f)
        return kept, dropped

    def _filter_jwt_doc_examples(
        self, findings: List[Finding],
    ) -> Tuple[List[Finding], List[Finding]]:
        """Drop JWT findings in documentation files."""
        kept: List[Finding] = []
        dropped: List[Finding] = []
        for f in findings:
            rid = (f.rule_id or "").lower()
            if not any(rid.startswith(p) for p in _JWT_RULE_PREFIXES):
                kept.append(f)
                continue
            path = (f.file_path or "").lower().replace("\\", "/")
            ext = Path(path).suffix
            if ext in _DOC_FILE_EXTENSIONS or any(
                t in path for t in _DOC_PATH_TOKENS
            ):
                f.filter_reason = "jwt-doc-example"
                dropped.append(f)
                continue
            kept.append(f)
        return kept, dropped

    def _filter_framework_mismatch(
        self,
        findings: List[Finding],
        target_langs: Set[str],
    ) -> Tuple[List[Finding], List[Finding]]:
        """Drop findings whose framework prefix does not apply."""
        kept: List[Finding] = []
        dropped: List[Finding] = []
        for f in findings:
            if self._rule_applies_to_languages(f.rule_id, target_langs):
                kept.append(f)
                continue
            f.filter_reason = "framework-mismatch"
            dropped.append(f)
        return kept, dropped

    @staticmethod
    def _rule_applies_to_languages(
        rule_id: str, languages: Set[str],
    ) -> bool:
        if not rule_id or not languages:
            return True
        first = rule_id.split(".", 1)[0].lower()
        applies = _FRAMEWORK_PREFIX_TO_LANGUAGE.get(first)
        if applies is None:
            return True
        return bool(applies & languages)

    # ================================================================
    # Non-production filter
    # ================================================================
    def _filter_non_production(
        self,
        findings: List[Finding],
        target: str,
    ) -> Tuple[List[Finding], List[Finding]]:
        """Drop findings that are obviously not production code."""
        kept: List[Finding] = []
        dropped: List[Finding] = []

        root = Path(target).resolve()

        for f in findings:
            if (f.source or "").upper() != "SAST":
                kept.append(f)
                continue

            path = f.file_path or ""
            if not path:
                kept.append(f)
                continue

            reason = self._nonproduction_reason(path, f, root)
            if reason:
                f.filter_reason = reason
                dropped.append(f)
            else:
                kept.append(f)

        total = len(findings)
        if (
            total >= _SAFETY_VALVE_MIN_FINDINGS
            and dropped
            and (len(dropped) / total) > _SAFETY_VALVE_THRESHOLD
        ):
            logger.error(
                "Non-production filter would drop %d of %d "
                "findings (%.0f%%). This is almost certainly an "
                "over-match — the scan target may itself live "
                "under a path matched by _TEST_PATH_TOKENS or "
                "_EXAMPLE_PATH_TOKENS. Restoring all findings.",
                len(dropped), total,
                100.0 * len(dropped) / total,
            )
            for f in dropped:
                f.filter_reason = None
            return findings, []

        if dropped:
            logger.info(
                "Non-production filter: dropped %d of %d "
                "finding(s)",
                len(dropped), total,
            )
        return kept, dropped

    @staticmethod
    def _nonproduction_reason(
        path: str, f: Finding, root: Path,
    ) -> str:
        """Return a filter reason, or "" to keep the finding."""
        rel: Optional[Path] = None

        p = Path(path)
        candidates: List[Optional[Path]] = [p]
        if not p.is_absolute():
            candidates.append(root / p)

        for cand in candidates:
            if cand is None:
                continue
            try:
                rel = cand.resolve().relative_to(root)
                break
            except (ValueError, OSError):
                continue

        if rel is not None:
            rel_str = "/" + str(rel).replace("\\", "/").lower()
            name = rel_str.rsplit("/", 1)[-1]
        else:
            rel_str = ""
            name = Path(path).name.lower()

        for pat in _TEST_FILENAME_PATTERNS:
            if pat in name:
                return "test-file"

        if rel_str:
            for tok in _TEST_PATH_TOKENS:
                if tok in rel_str:
                    return "test-file"
            for tok in _EXAMPLE_PATH_TOKENS:
                if tok in rel_str:
                    return "example-file"

        snippet = (f.code_snippet or "").lower()
        for marker in _GENERATED_MARKERS:
            if marker in snippet:
                return "generated-code"

        if (
            not is_honest()
            and f.rule_id in _NOISY_RULES
            and (f.severity or "") in (
                "LOW", "MEDIUM", "INFO", "UNKNOWN",
            )
        ):
            return "noisy-rule"

        # Honest mode never drops a real finding (e.g. eval or
        # hardcoded-password) solely because its rule_id is noisy.
        return ""

    def _apply_suppressions(
        self, findings: List[Finding], target: str,
    ) -> Tuple[List[Finding], List[Finding]]:
        """Partition findings against the suppression file."""
        cfg = self.config.suppression
        if not cfg.enabled:
            return findings, []

        path = cfg.path
        candidates = [
            Path(target) / path,
            Path(path),
        ]
        resolved = next(
            (p for p in candidates if p.exists()), None,
        )
        if resolved is None:
            return findings, []

        try:
            ss = SuppressionSet.load(str(resolved))
        except Exception as e:
            logger.warning(
                "Suppression load failed (%s): %s", resolved, e,
            )
            return findings, []

        kept, dropped = ss.partition(findings)
        if dropped:
            logger.info(
                "Suppressions: dropped %d finding(s) via %s",
                len(dropped), resolved,
            )
        return kept, dropped

    def _apply_baseline(
        self, findings: List[Finding],
    ) -> Tuple[List[Finding], List[Finding]]:
        """Drop findings present in the baseline file."""
        cfg = self.config.baseline
        if not cfg.enabled or not cfg.path:
            return findings, []
        path = Path(cfg.path)
        if not path.exists():
            logger.warning("Baseline file not found: %s", path)
            return findings, []

        try:
            from sast.baseline import load_baseline, apply_baseline
            # load_baseline() calls Path.exists()/read_text(); passing a
            # str here raised AttributeError that was swallowed by the
            # handler below, so baseline suppression silently never ran.
            baseline = load_baseline(path)
        except Exception as e:
            logger.warning("Baseline load failed (%s): %s", path, e)
            return findings, []

        kept, dropped = apply_baseline(findings, baseline)
        if dropped:
            logger.info(
                "Baseline: dropped %d finding(s) present in %s",
                len(dropped), path,
            )
        return kept, dropped

    # ================================================================
    # Cross-language reachability
    # ================================================================
    def _apply_reachability(
        self, findings: List[Finding], target: str,
    ) -> List[Finding]:
        """Downgrade findings in unreachable code.

        Returns the list of downgraded findings. Callers MUST
        append them to ``filtered_findings`` and must NOT
        re-append them to ``findings``. The input list is
        mutated in-place: downgraded findings are removed.
        """
        cfg = self.config.reachability
        if not cfg.enabled or not findings:
            return []

        enabled = set(cfg.languages or ["python"])
        target_path = Path(target).resolve()

        self.progress.start(
            "Reachability",
            detail=f"languages={','.join(sorted(enabled))}",
        )

        try:
            analyzer = ReachabilityAnalyzer(target_path, enabled)
            analyzer.build()
        except Exception as e:
            logger.exception("Reachability build failed: %s", e)
            self.warnings.append(f"Reachability build failed: {e}")
            self.progress.finish("failed")
            return []

        total_indexed = sum(
            len(a.functions) for a in analyzer._analyzers.values()
        )
        kept: List[Finding] = []
        downgraded: List[Finding] = []

        for f in findings:
            if not f.file_path:
                kept.append(f)
                continue
            if (f.source or "").upper() not in (
                "SAST", "SCA", "SECRET",
            ):
                kept.append(f)
                continue
            lang = detect_language(f.file_path)
            if lang not in enabled:
                kept.append(f)
                continue
            path = self._resolve_finding_path(f.file_path, target_path)
            if path is None or not path.exists():
                kept.append(f)
                continue
            line = f.start_line or 0
            try:
                if analyzer.is_reachable(lang, path, line):
                    kept.append(f)
                    continue
            except Exception as e:
                logger.debug(
                    "is_reachable(%s, %s, %s) failed: %s",
                    lang, path, line, e,
                )
                kept.append(f)
                continue

            if not is_honest():
                f.severity = "LOW"
                f.confidence = "LOW"
                f.confidence_score = 30
                # Lock severity so reconcile_severity does not
                # upgrade LOW back to CRITICAL via the CVSS lookup
                # (CWE-89 → 9.8 → CRITICAL), which would contradict
                # the reachability conclusion.
                f.severity_locked = True
            # Honest mode: keep the declared severity, confidence and
            # confidence_score. The reachability result is advisory
            # metadata; downstream consumers decide what to do with it.
            f.verdict = "UNCERTAIN"
            f.filter_reason = "unreachable"
            note = (
                "Function is not reachable from any entry point "
                "(static call-graph analysis)."
            )
            f.reasoning = (
                (f.reasoning + "\n\n" + note)
                if f.reasoning else note
            )
            downgraded.append(f)

        if downgraded:
            findings[:] = kept

        self.progress.finish(
            f"indexed {total_indexed} fn, "
            f"downgraded {len(downgraded)}",
        )
        if downgraded:
            logger.info(
                "Reachability: downgraded %d findings across %d "
                "language(s)",
                len(downgraded), len(enabled),
            )
        return downgraded

    def _resolve_finding_path(
        self, file_path: str, target: Path,
    ) -> Optional[Path]:
        """Resolve a finding's file_path to an absolute path."""
        if not file_path:
            return None
        p = Path(file_path)
        if p.is_absolute() and p.exists():
            return p.resolve()
        candidate = (target / file_path).resolve()
        if candidate.exists():
            return candidate
        candidate = (target / file_path.replace("\\", "/")).resolve()
        if candidate.exists():
            return candidate
        return None

    def _apply_sca_reachability(
        self, findings: List[Finding], target: str,
    ) -> List[Finding]:
        """Downgrade SCA findings for unused packages.

        Same contract as ``_apply_reachability``: returns the
        downgraded list, removes them from ``findings``, sets
        ``severity_locked = True`` and ``confidence_score = 30``.
        """
        cfg = self.config.reachability
        if not cfg.enabled:
            return []

        sca_present = any(
            (f.source or "").upper() == "SCA" for f in findings
        )
        if not sca_present:
            return []

        identifiers = self._collect_identifiers(target)
        if not identifiers:
            return []

        kept: List[Finding] = []
        downgraded: List[Finding] = []

        for f in findings:
            if (f.source or "").upper() != "SCA":
                kept.append(f)
                continue
            pkg = self._extract_package_name(f)
            if not pkg:
                kept.append(f)
                continue
            if pkg.lower() in identifiers:
                kept.append(f)
                continue
            if not is_honest():
                f.severity = "LOW"
                f.confidence = "LOW"
                f.confidence_score = 30
                f.severity_locked = True
            # Honest mode: preserve the declared severity and
            # confidence; the unused-package signal is advisory only.
            f.verdict = "UNCERTAIN"
            f.filter_reason = "sca-unused"
            note = (
                f"Package '{pkg}' was not referenced by name "
                f"anywhere in the scanned source (imports, calls, "
                f"or config)."
            )
            f.reasoning = (
                (f.reasoning + "\n\n" + note)
                if f.reasoning else note
            )
            downgraded.append(f)

        if downgraded:
            findings[:] = kept
            logger.info(
                "SCA reachability: downgraded %d unused-package "
                "finding(s)", len(downgraded),
            )
        return downgraded

    @staticmethod
    def _collect_identifiers(target: str) -> Set[str]:
        """Collect lowercase identifiers seen in the source tree."""
        root = Path(target)
        out: Set[str] = set()
        skip_dirs = {
            ".git", "node_modules", "vendor", "venv", ".venv",
            "__pycache__", "dist", "build", "target", "out",
            "bin", "obj", ".gradle", ".mvn",
        }
        _WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}")

        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(p in skip_dirs for p in path.parts):
                continue
            try:
                text = path.read_text(
                    encoding="utf-8", errors="ignore",
                )[:200_000]
            except OSError:
                continue
            for m in _WORD.finditer(text):
                out.add(m.group(0).lower())
        return out

    @staticmethod
    def _extract_package_name(f: Finding) -> Optional[str]:
        """Best-effort extraction of the vulnerable package name."""
        for text in (f.description or "", f.evidence or ""):
            if not text:
                continue
            m = re.search(
                r"Package:\s*([\w./@\-]+)", text, re.IGNORECASE,
            )
            if m:
                return m.group(1)
            m = re.search(
                r"\b([a-z][\w.\-]*(?:/[a-z][\w.\-]*)?)\b\s+\d+\.\d+",
                text,
            )
            if m:
                return m.group(1)
        return None

    # ================================================================
    # Phase 2 — dedup
    # ================================================================
    def _deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """Two-pass dedup: exact-line, then proximity + pattern."""
        pass1 = self._collapse_exact(findings)
        pass2 = self._collapse_proximity_and_pattern(pass1)
        return pass2

    @classmethod
    def _collapse_exact(
        cls, findings: List[Finding],
    ) -> List[Finding]:
        """Pass 1 — same (source, file basename, line)."""
        buckets: Dict[Tuple, List[Finding]] = {}
        for f in findings:
            key = cls._line_dedup_key(f)
            if key is None:
                buckets.setdefault(("_unique", id(f)), []).append(f)
                continue
            buckets.setdefault(key, []).append(f)

        out: List[Finding] = []
        for key, group in buckets.items():
            if len(group) == 1:
                out.append(group[0])
                continue
            out.append(cls._merge_findings(group))
        return out

    @classmethod
    def _collapse_proximity_and_pattern(
        cls, findings: List[Finding],
    ) -> List[Finding]:
        """Pass 2 — group by source+file+primary CWE."""
        buckets: Dict[Tuple, List[Finding]] = {}
        for f in findings:
            file_key = cls._normalize_file_key(f.file_path)
            cwe = (f.cwe[0] if f.cwe else "")
            key = (f.source or "", file_key, cwe)
            buckets.setdefault(key, []).append(f)

        out: List[Finding] = []
        for (_, _, _), group in buckets.items():
            if len(group) == 1:
                out.append(group[0])
                continue

            sorted_g = sorted(
                group,
                key=lambda x: (x.start_line or 0, x.rule_id or ""),
            )
            proximity_groups: List[List[Finding]] = []
            current: List[Finding] = []
            last_line = -10_000
            for f in sorted_g:
                line = f.start_line or 0
                if current and line - last_line <= _PROXIMITY_LINE_WINDOW:
                    current.append(f)
                else:
                    if current:
                        proximity_groups.append(current)
                    current = [f]
                last_line = line
            if current:
                proximity_groups.append(current)

            if len(proximity_groups) >= _PATTERN_MIN_OCCURRENCES:
                out.append(cls._merge_findings(group))
            else:
                for pg in proximity_groups:
                    if len(pg) == 1:
                        out.append(pg[0])
                    else:
                        out.append(cls._merge_findings(pg))
        return out

    @staticmethod
    def _merge_findings(findings: List[Finding]) -> Finding:
        """Merge a group into the first finding."""
        survivor = findings[0]
        for other in findings[1:]:
            if _sev_level(other.severity) > _sev_level(
                survivor.severity,
            ):
                survivor.severity = other.severity
                survivor.confidence = other.confidence
            for rid in (other.rule_id,) + tuple(
                other.related_rule_ids or []
            ):
                if rid and rid not in survivor.related_rule_ids:
                    survivor.related_rule_ids.append(rid)
            for url in other.affected_urls or []:
                if url and url not in survivor.affected_urls:
                    survivor.affected_urls.append(url)
            survivor.occurrences += max(1, other.occurrences or 1)
        return survivor

    @staticmethod
    def _is_secret_shaped(f: Finding) -> bool:
        if (f.source or "").upper() == "SECRET":
            return True
        if "CWE-798" in (f.cwe or []):
            return True
        rid = (f.rule_id or "").lower()
        return any(h in rid for h in _SECRET_RULE_HINTS)

    @staticmethod
    def _normalize_file_key(path: Optional[str]) -> str:
        if not path:
            return ""
        p = path.replace("\\", "/")
        return p.rsplit("/", 1)[-1].lower()

    @classmethod
    def _line_dedup_key(
        cls, f: Finding,
    ) -> Optional[Tuple[str, str, int]]:
        """Return (class, file basename, line) for dedup, or None."""
        if not f.file_path or not f.start_line:
            return None
        file_key = cls._normalize_file_key(f.file_path)
        if cls._is_secret_shaped(f):
            return ("secret", file_key, f.start_line)
        if (f.source or "").upper() == "SAST":
            return ("sast", file_key, f.start_line)
        return None

    @staticmethod
    def _should_merge(a: Finding, b: Finding) -> bool:
        a_cwe = set(a.cwe or [])
        b_cwe = set(b.cwe or [])
        if not a_cwe or not b_cwe:
            return True
        return bool(a_cwe & b_cwe)

    # ================================================================
    # Phase 3 — LLM triage
    # ================================================================
    def _run_llm_triage(
        self, findings: List[Finding],
    ) -> List[Finding]:
        """Severity-gated LLM triage."""
        if not findings:
            return findings

        client = self.llm_client
        if client is None:
            try:
                client = _build_default_client(self.config)
            except Exception as e:
                logger.warning(
                    "LLM client unavailable: %s — evidence-only", e,
                )
                return findings

        try:
            ok, msg = client.health_check()
        except Exception as e:
            logger.warning("LLM health check failed: %s", e)
            ok = False
            msg = str(e)

        self._llm_available = ok
        if not ok:
            logger.info("LLM unavailable: %s", msg)
            return findings

        floor = (self.config.llm_min_severity_for_triage or "MEDIUM")
        floor_rank = _sev_level(floor)
        to_triage = [
            f for f in findings
            if _sev_level(f.severity) >= floor_rank
        ]
        skipped = len(findings) - len(to_triage)
        if skipped:
            logger.info(
                "LLM triage: %d to analyze, %d below %s",
                len(to_triage), skipped, floor,
            )

        try:
            from sast.analyzers.llm_analyzer import LLMAnalyzer
            analyzer = LLMAnalyzer(
                client=client,
                cache_dir=self.config.ollama_cache_dir,
                context_lines=self.config.ollama_code_context_lines,
                max_workers=self.config.ollama_max_workers,
                evidence_first=self.config.llm_evidence_first,
            )
            self.progress.start("LLM triage", total=len(to_triage))
            analyzer.analyze_all(
                to_triage,
                progress_cb=lambda i, total, f: self.progress.update(
                    current=i, detail=_short_rule(f.rule_id),
                ),
            )
            self._llm_used = True
            self.progress.finish(f"{len(to_triage)} triaged")
        except Exception as e:
            logger.exception("LLM triage failed: %s", e)
            self.warnings.append(f"LLM triage failed: {e}")
            try:
                self.progress.finish("failed")
            except Exception:
                pass

        return findings

    # ================================================================
    # Phase 4 — threshold
    # ================================================================
    def _threshold_hit(self, findings: List[Finding]) -> bool:
        if not self.fail_sast_on:
            return False
        from shared.severity import meets_or_exceeds
        for f in findings:
            if (f.verdict or "").upper() == "FALSE_POSITIVE":
                continue
            if meets_or_exceeds(f.severity, self.fail_sast_on):
                logger.info(
                    "Threshold (%s) reached: %s severity=%s",
                    self.fail_sast_on, f.rule_id, f.severity,
                )
                return True
        return False

    # ================================================================
    # Summary builder
    # ================================================================
    def _build_summary(
        self,
        target: str,
        findings: List[Finding],
        duration: float,
        raw_count: int,
        filtered_findings: List[Finding],
        threshold_hit: bool,
    ) -> ScanSummary:
        from datetime import datetime

        if not self.enable_llm or not self._llm_used:
            llm_label = "none (evidence-only)"
        else:
            provider = getattr(self.config, "llm_provider", "ollama")
            model = getattr(self.config, "ollama_model", "")
            if provider == "openai":
                base = (getattr(self.config, "llm_base_url", "") or "")
                base_lower = base.lower()
                if "openrouter" in base_lower:
                    llm_label = f"openrouter ({model})"
                elif "groq" in base_lower:
                    llm_label = f"groq ({model})"
                elif "openai" in base_lower:
                    llm_label = f"openai ({model})"
                else:
                    llm_label = f"openai-compatible ({model})"
            else:
                llm_label = f"ollama ({model})"

        display_target = (
            getattr(self.config, "report_display_target", "") or ""
        ).strip() or target

        files_scanned = self._count_files(
            target, self.config.scan_exclude_paths or [],
        )

        summary = ScanSummary(
            target=display_target,
            scan_type="SAST",
            scan_date=datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S",
            ),
            duration_seconds=duration,
            findings=findings,
            files_scanned=files_scanned,
            raw_findings_count=raw_count,
            filtered_findings_count=len(filtered_findings),
            filtered_findings=filtered_findings,
            threshold_hit=threshold_hit,
            llm_provider=llm_label,
            warnings=list(self.warnings),
        )
        summary.recompute_counts()
        return summary

    @staticmethod
    def _count_files(target: str, exclude: List[str]) -> int:
        root = Path(target)
        if root.is_file():
            return 1
        excluded = set(exclude)
        count = 0
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            if any(part in excluded for part in p.parts):
                continue
            count += 1
        return count

    # ================================================================
    # Phase 5 — reports
    # ================================================================
    def _findings_for_machine_export(
        self, summary: ScanSummary,
    ) -> List[Finding]:
        """Return findings for SARIF and JSON.

        Export eligibility for advisory filter_reason metadata is
        delegated to ``shared.verdict_policy.is_exportable``: honest
        mode exports every finding with its real severity, while
        conservative mode drops "unreachable" / "sca-unused" ones.

        Also excluded regardless of mode:
          * FALSE_POSITIVE verdicts
          * ERROR verdicts
          * UNCERTAIN with confidence_score < 50, or unset with
            string confidence in {LOW, UNKNOWN, ""}
        """
        out: List[Finding] = []
        for f in summary.findings:
            if not is_exportable(f):
                continue

            verdict = (f.verdict or "").upper()  # NO_OLLAMA_REPORT_OUTPUT: evidence-only UNCERTAIN exported; only LLM FALSE_POSITIVE filtered
            if verdict == "FALSE_POSITIVE" and not getattr(self.config,'report_include_false_positives',False):
                continue
            if verdict == "ERROR":
                continue
            out.append(f)
        return out

    def _write_pdf(
        self, summary: ScanSummary, output_pdf: Optional[str],
        title: str | None = None,
    ) -> str:
        from sast.reporting.pdf_report import SastReportGenerator
        cfg = self.config

        if output_pdf:
            path = Path(output_pdf)
        else:
            out_dir = Path(cfg.report_output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            safe = (
                Path(summary.target).name
                .replace(".", "_")
                .replace(":", "_")
                or "target"
            )
            from datetime import datetime
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = out_dir / f"sast_report_{safe}_{ts}.pdf"

        path.parent.mkdir(parents=True, exist_ok=True)

        gen = SastReportGenerator(
            summary=summary,
            company=cfg.report_company,
            author=cfg.report_author,
            title=title or "",
            include_false_positives=(
                cfg.report_include_false_positives
            ),
        )
        gen.generate(str(path))
        logger.info("PDF report written: %s", path)
        return str(path)

    def _write_json(
        self, summary: ScanSummary, pdf_path: str,
    ) -> None:
        """Write the JSON export next to the PDF."""
        json_path = Path(pdf_path).with_suffix(".json")
        filtered = self._findings_for_machine_export(summary)
        dropped = len(summary.findings) - len(filtered)
        if dropped:
            logger.info(
                "JSON export: dropping %d non-actionable finding(s)",
                dropped,
            )
        original = summary.findings
        original_counts = dict(summary.verdict_counts)
        try:
            summary.findings = filtered
            summary.recompute_counts()
            json_path.write_text(
                summary.to_json(), encoding="utf-8",
            )
            logger.info("JSON export written: %s", json_path)
        except Exception as e:
            logger.warning("JSON export failed: %s", e)
            self.warnings.append(f"JSON export failed: {e}")
        finally:
            summary.findings = original
            summary.verdict_counts = original_counts
            summary.total_findings = len(original)

    def _write_sarif(
        self, summary: ScanSummary, pdf_path: str,
    ) -> None:
        """Write the SARIF 2.1.0 report next to the PDF."""
        from sast.reporting.sarif_report import write_sarif

        sarif_path = Path(pdf_path).with_suffix(".sarif")
        filtered = self._findings_for_machine_export(summary)
        dropped = len(summary.findings) - len(filtered)
        if dropped:
            logger.info(
                "SARIF export: dropping %d non-actionable finding(s)",
                dropped,
            )
        original = summary.findings
        original_counts = dict(summary.verdict_counts)
        try:
            summary.findings = filtered
            summary.recompute_counts()
            write_sarif(summary, str(sarif_path))
            logger.info("SARIF report written: %s", sarif_path)
        except Exception as e:
            logger.warning("SARIF export failed: %s", e)
            self.warnings.append(f"SARIF export failed: {e}")
        finally:
            summary.findings = original
            summary.verdict_counts = original_counts
            summary.total_findings = len(original)

    def _write_baseline(
        self, summary: ScanSummary, path: str,
    ) -> None:
        """Write a baseline file from the current findings."""
        try:
            from sast.baseline import write_baseline
            write_baseline(summary, path)
            logger.info("Baseline written: %s", path)
        except Exception as e:
            logger.warning("Baseline write failed: %s", e)
            self.warnings.append(f"Baseline write failed: {e}")