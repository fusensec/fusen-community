#!/usr/bin/env python3
"""Unified SAST + DAST CLI."""
from __future__ import annotations

import argparse
import asyncio
import io
import os
import sys
import time
import zipfile

import httpx
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path
from typing import Any, Optional, Set


def _get_version() -> str:
    for name in ("fusen-community", "fusen", "fusen-enterprise", "fusen-trial"):
        try:
            return _pkg_version(name)
        except PackageNotFoundError:
            continue
    return "0.1.0"

from rich.console import Console
from rich.panel import Panel

from config.settings import load_sast_config, load_dast_config
_EDITION = "community"


def _verify_edition() -> None:
    """Refuse to run this edition under a different SCANNER_MODE."""
    import os
    mode = os.environ.get("SCANNER_MODE", "").strip().lower()
    if mode and mode != _EDITION:
        raise RuntimeError(
            f"This build is Fusen {_EDITION}, but SCANNER_MODE={mode!r}. "
            f"Set SCANNER_MODE={_EDITION!r} or deploy the {mode} edition."
        )

from core.exceptions import ConfigError
from core.logging_setup import setup_logging
from core.progress import ProgressReporter
from dast.scanner import DastScanner
from sast.orchestrator import SastOrchestrator
from shared.llm_client import OllamaInstance
from shared.llm_factory import build_llm_client
from correlation.correlator import Correlator


console = Console()


def packaged_path(relative: str) -> str:
    """Resolve a bundled config path from CWD or the installed package."""
    local = Path(relative)
    if local.exists():
        return str(local)
    installed = Path(__file__).resolve().parent / relative
    return str(installed) if installed.exists() else str(local)


EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_USAGE = 2


_VALID_FORMATS = {"pdf", "html", "json", "sarif"}


def _parse_report_formats(value: str) -> Set[str]:
    if not value:
        return {"pdf"}
    normalized = value.strip().lower()
    if normalized == "all":
        return set(_VALID_FORMATS)
    parts = {
        p.strip().lower()
        for p in normalized.split(",")
        if p.strip()
    }
    if not parts:
        raise argparse.ArgumentTypeError(
            "at least one report format is required"
        )
    invalid = parts - _VALID_FORMATS
    if invalid:
        raise argparse.ArgumentTypeError(
            f"unknown report format(s): {', '.join(sorted(invalid))}. "
            f"Valid: pdf, html, json, sarif, all"
        )
    return parts


_STOP_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _parse_fail_severity(value: str) -> str:
    normalized = str(value).strip().upper()
    if normalized not in _STOP_LEVELS:
        raise argparse.ArgumentTypeError(
            f"invalid severity: {value!r}. "
            f"Must be one of: critical, high, medium, low"
        )
    return normalized


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fusen",
        description="Fusen — SAST + SCA + secrets + DAST scanner",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"%(prog)s {_get_version()}",
    )
    parser.add_argument(
        "mode", choices=["sast", "sca", "secrets", "dast", "all", "image", "iac",
                 "record-login", "doctor", "init", "update-data", "setup"],
        help="Which scan to run",
    )
    parser.add_argument(
        "target",
        nargs="?", default=None,
        help="File/directory (SAST) or URL (DAST/ALL). "
             "Optional when --targets-file is passed.",
    )

    # Config
    parser.add_argument(
        "-cs", "--sast-config", default=packaged_path("config/sastconfig.yaml"),
    )
    parser.add_argument(
        "-cd", "--dast-config", default=None,
        help="Explicit DAST YAML file. Overrides --profile.",
    )
    parser.add_argument(
        "--profile", choices=("quick", "normal"),
        default="normal",
        help="DAST profile. Selects config/dastconfig_<profile>.yaml "
             "(normal uses config/dastconfig.yaml). "
             "Default: normal. An explicit --dast-config wins.",
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="Output PDF path (YAML for record-login)",
    )

    # Report format (DAST + ALL)
    parser.add_argument(
        "--report-format", "--format",
        default="pdf",
        type=_parse_report_formats,
        metavar="FMT",
        help=(
            "Report format(s) to write for DAST. Comma-separated or "
            "'all'. Valid: pdf, html, json. Default: pdf. "
            "(SAST always writes PDF + JSON; see --sarif.)"
        ),
    )

    # SAST flags
    parser.add_argument(
        "--no-sast", action="store_true",
        help="SAST mode: skip Semgrep phase",
    )
    parser.add_argument(
        "--no-sca", action="store_true",
        help="SAST mode: skip Trivy phase",
    )
    parser.add_argument(
        "--no-secrets", action="store_true",
        help="SAST mode: skip Gitleaks phase",
    )
    parser.add_argument(
        "--no-custom-rules", action="store_true",
        help="SAST mode: skip the built-in rule files in sast/rules/",
    )
    parser.add_argument(
        "--include-fp", action="store_true",
        help="SAST mode: include false positives in PDF",
    )

    # SAST baseline / suppressions / SARIF
    parser.add_argument(
        "--baseline", default=None, metavar="PATH",
        help=(
            "SAST: suppress findings present in this baseline file. "
            "The file may be a prior JSON export or a SARIF report."
        ),
    )
    parser.add_argument(
        "--write-baseline", default=None, metavar="PATH",
        help=(
            "SAST: after the scan completes, write the current "
            "findings as a baseline for future runs."
        ),
    )
    parser.add_argument(
        "--suppressions", default=None, metavar="PATH",
        help=(
            "SAST: path to a suppression YAML file. When omitted, "
            "the scanner looks for sast-suppressions.yaml in the "
            "target directory, then in the working directory."
        ),
    )
    parser.add_argument(
        "--sarif", action="store_true",
        help=(
            "SAST: write a SARIF 2.1.0 report alongside the PDF "
            "and JSON."
        ),
    )

    # Fail thresholds (post-scan CI gate)
    parser.add_argument(
        "--fail-sast-on",
        default=None,
        type=_parse_fail_severity,
        metavar="LEVEL",
        help=(
            "Exit non-zero if any SAST finding at LEVEL or higher "
            "is present after the scan completes. The scan always "
            "runs to completion and the report is always written. "
            "FALSE_POSITIVE findings are excluded. "
            "LEVEL: critical | high | medium | low."
        ),
    )
    parser.add_argument(
        "--fail-dast-on",
        default=None,
        type=_parse_fail_severity,
        metavar="LEVEL",
        help=(
            "Exit non-zero if any DAST finding at LEVEL or higher "
            "is present after the scan completes."
        ),
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help=(
            "Run the threshold check for reporting purposes but "
            "always exit 0."
        ),
    )

    parser.add_argument(
        "--fail-on", default=None, type=_parse_fail_severity, metavar="LEVEL",
        help="Unified CI gate: applies to SAST and DAST "
             "(--fail-sast-on/--fail-dast-on override per scanner).",
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="Suppress banners/panels (CI logs). Errors still print.",
    )

    # DAST flags
    parser.add_argument(
        "--scan-type", "--checks", dest="scan_type", default="all",
        choices=["all", "xss", "sqli", "rce", "lfi",
                 "ssrf", "xxe", "open_redirect"],
    )
    parser.add_argument(
        "--headless", dest="headless",
        action="store_true", default=None,
    )
    parser.add_argument(
        "--no-headless", dest="headless",
        action="store_false",
    )
    parser.add_argument(
        "--auth-config",
        default=None,
        metavar="PATH",
        help=(
            "Path to a YAML file describing how to authenticate "
            "to the DAST target."
        ),
    )

    # Combined CLI
    parser.add_argument(
        "--dast-url",
        default=None,
        metavar="URL",
        help="In 'all' mode, the URL to run DAST against.",
    )

    # Bulk DAST
    parser.add_argument(
        "--targets-file",
        default=None,
        help="Path to a file with one target URL per line.",
    )
    parser.add_argument(
        "--targets-resume",
        default=None,
        help="Override the resume file path.",
    )
    parser.add_argument(
        "--targets-fail",
        default=None,
        help="Override the failed-targets file path.",
    )
    parser.add_argument(
        "--skip-existing-reports",
        action="store_true",
        help="Skip targets that already have a report on disk.",
    )

    # --- Bulk scanner failure-retry policy ---------------------
    # Both flags are opt-in so historical behaviour (retry every
    # failed target on every run) is preserved by default.
    parser.add_argument(
        "--skip-failed", action="store_true",
        help=(
            "Skip targets that have failed in a prior run. "
            "By default a failed target is retried on every run."
        ),
    )
    parser.add_argument(
        "--max-attempts", type=int, default=0, metavar="N",
        help=(
            "Retry a failed target up to N times total, then skip. "
            "0 (default) = retry forever. "
            "--skip-failed is shorthand for --max-attempts 1."
        ),
    )

    # Shared LLM overrides
    parser.add_argument(
        "--llm-host", default=None,
        help=(
            "Override the LLM endpoint for both SAST and DAST "
            "configs. Sets ollama_host for provider=ollama, and "
            "llm_base_url for provider=openai."
        ),
    )
    parser.add_argument(
        "--llm-model", default=None,
        help="Override the default LLM model for both configs.",
    )
    parser.add_argument(
        "--llm-provider", default=None,
        choices=["ollama", "openai"],
        help=(
            "Override the LLM provider for both configs. Normally "
            "read from the yaml; this flag wins when set."
        ),
    )
    parser.add_argument(
        "--no-llm", action="store_true",
        help="Disable LLM enrichment entirely for both scanners.",
    )
    parser.add_argument(
        "--repo-name", default=os.environ.get("FUSEN_REPO_NAME", ""),
        help="Required repository / target name (or set FUSEN_REPO_NAME).",
    )
    parser.add_argument(
        "--server", default="",
        help="Fusen server URL, e.g. http://localhost:3000. "
             "With --api-key the scan runs through the API and is stored in the DB.",
    )
    parser.add_argument(
        "--api-key", default=os.environ.get("FUSEN_API_KEY", ""),
        help="API key (fusen_...). Prefer FUSEN_API_KEY env. Requires --server.",
    )
    parser.add_argument(
        "--org-id", default="",
        help="Organisation UUID for Enterprise/Trial API scans (optional).",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def _apply_overrides(sast_cfg, dast_cfg, args) -> None:
    if args.no_llm:
        sast_cfg.ollama_host = ""
        sast_cfg.llm_base_url = ""
        sast_cfg.llm_api_key = ""
        dast_cfg.enable_llm = False
        dast_cfg.ollama_host = ""
        dast_cfg.llm_base_url = ""
        dast_cfg.llm_api_key = ""
        return

    provider = getattr(args, "llm_provider", None)
    if provider:
        sast_cfg.llm_provider = provider
        dast_cfg.llm_provider = provider

    if args.llm_host:
        sast_cfg.ollama_host = args.llm_host
        sast_cfg.llm_base_url = args.llm_host
        dast_cfg.ollama_host = args.llm_host
        dast_cfg.llm_base_url = args.llm_host
        base = args.llm_host.rstrip("/")
        if base.endswith("/api"):
            base = base[:-4]
        dast_cfg.ollama_api_url = f"{base}/api/generate"

    if args.llm_model:
        sast_cfg.ollama_model = args.llm_model
        dast_cfg.ollama_model = args.llm_model

    if args.headless is not None:
        dast_cfg.headless_mode = args.headless
    if args.include_fp:
        sast_cfg.report_include_false_positives = True
    if getattr(args, "no_custom_rules", False):
        sast_cfg.semgrep_custom_rules_enabled = False

    if getattr(args, "baseline", None):
        sast_cfg.baseline.path = args.baseline
        sast_cfg.baseline.enabled = True
    if getattr(args, "suppressions", None):
        sast_cfg.suppression.path = args.suppressions
        sast_cfg.suppression.enabled = True


def _build_llm_client_for(
    cfg,
    kind: str,
    no_llm: bool = False,
) -> Optional[Any]:
    label = "SAST" if kind == "sast" else "DAST"

    if no_llm:
        return None

    if kind == "dast":
        if not getattr(cfg, "enable_llm", True):
            console.print(
                "[yellow]DAST LLM disabled by config "
                "(llm.enable: false).[/yellow]"
            )
            return None

    provider = (
        getattr(cfg, "llm_provider", "") or "ollama"
    ).strip().lower()

    base_url = (getattr(cfg, "llm_base_url", "") or "").strip()
    api_key = (getattr(cfg, "llm_api_key", "") or "").strip()

    if provider == "openai":
        if not base_url:
            console.print(
                f"[yellow]{label} LLM: provider=openai but "
                f"llm.base_url is empty. Set it in the yaml or "
                f"pass --llm-host. Running evidence-only."
                f"[/yellow]"
            )
            return None
        if not api_key:
            console.print(
                f"[yellow]{label} LLM: provider=openai but "
                f"llm.api_key is empty. Export the environment "
                f"variable referenced by ${{env:...}} in the yaml "
                f"(e.g. OPENROUTER_API_KEY). Running "
                f"evidence-only.[/yellow]"
            )
            return None

    primary_model = (
        getattr(cfg, "ollama_model", "")
        or "deepseek-coder-v2:16b"
    )
    fallbacks: list[OllamaInstance] = []
    for fb in getattr(cfg, "ollama_fallback_hosts", []) or []:
        if not fb.host:
            continue
        fallbacks.append(OllamaInstance(
            host=fb.host,
            model=fb.model or primary_model,
            model_triage=getattr(fb, "model_triage", "") or "",
            model_patch=getattr(fb, "model_patch", "") or "",
            model_summary=getattr(fb, "model_summary", "") or "",
            model_dast=getattr(fb, "model_dast", "") or "",
        ))

    timeout_ms = int(getattr(cfg, "ollama_timeout_ms", 600_000))
    timeout_s = max(30, timeout_ms // 1000)

    try:
        client = build_llm_client(
            provider=provider,
            ollama_host=(
                getattr(cfg, "ollama_host", "")
                or "http://localhost:11434"
            ),
            ollama_model=primary_model,
            fallback_hosts=fallbacks,
            max_fallback_attempts=int(getattr(
                cfg, "ollama_max_fallback_attempts", -1,
            )),
            openai_base_url=base_url,
            openai_api_key=api_key,
            openai_model=primary_model,
            model_triage=(
                getattr(cfg, "ollama_model_triage", "") or ""
            ),
            model_patch=(
                getattr(cfg, "ollama_model_patch", "") or ""
            ),
            model_summary=(
                getattr(cfg, "ollama_model_summary", "") or ""
            ),
            model_dast=(
                getattr(cfg, "ollama_model_dast", "") or ""
            ),
            context_window=int(getattr(
                cfg, "ollama_context_window", 16384,
            )),
            temperature=float(getattr(
                cfg, "ollama_temperature", 0.0,
            )),
            timeout=timeout_s,
            max_retries=int(getattr(cfg, "ollama_max_retries", 3)),
        )
    except ValueError as e:
        console.print(
            f"[yellow]{label} LLM configuration error:[/yellow] {e}"
        )
        console.print(
            f"[yellow]{label} running in evidence-only mode."
            f"[/yellow]"
        )
        return None
    except Exception as e:
        console.print(
            f"[yellow]{label} LLM init failed:[/yellow] {e}"
        )
        console.print(
            f"[yellow]{label} running in evidence-only mode."
            f"[/yellow]"
        )
        return None

    primary = getattr(client, "primary", None)
    if primary is not None:
        primary.model_triage = (
            getattr(cfg, "ollama_model_triage", "") or ""
        )
        primary.model_patch = (
            getattr(cfg, "ollama_model_patch", "") or ""
        )
        primary.model_summary = (
            getattr(cfg, "ollama_model_summary", "") or ""
        )
        primary.model_dast = (
            getattr(cfg, "ollama_model_dast", "") or ""
        )

    try:
        ok, msg = client.health_check()
    except Exception as e:
        console.print(
            f"[yellow]{label} LLM health check failed:[/yellow] {e}"
        )
        console.print(
            f"[yellow]{label} running in evidence-only mode."
            f"[/yellow]"
        )
        return None

    if ok:
        console.print(f"[green]{label} LLM ready:[/green] {msg}")
    else:
        console.print(
            f"[yellow]{label} LLM unavailable:[/yellow] {msg}"
        )
        console.print(
            f"[yellow]{label} running in evidence-only mode."
            f"[/yellow]"
        )
    return client


def _threshold_exit_code(
    summary, args, scan_label: str,
) -> int:
    if not getattr(summary, "threshold_hit", False):
        return EXIT_OK
    if args.no_fail:
        console.print(
            f"[yellow]{scan_label} threshold "
            f"({args.fail_sast_on or args.fail_dast_on}) reached; "
            f"--no-fail set, exiting 0.[/yellow]"
        )
        return EXIT_OK
    threshold = args.fail_sast_on or args.fail_dast_on
    console.print(
        f"[bold red]{scan_label} threshold ({threshold}) reached; "
        f"exiting {EXIT_THRESHOLD} so the CI job fails."
        f"[/bold red]"
    )
    return EXIT_THRESHOLD


def run_sast(
    args, sast_cfg, sast_client: Optional[Any],
) -> int:
    progress = ProgressReporter(verbose=args.verbose)
    progress.banner(f"SAST scan: {args.target}")
    if args.fail_sast_on:
        progress.banner(
            f"Fail threshold: {args.fail_sast_on} "
            f"(checked after the scan completes)"
        )
    if getattr(args, "baseline", None):
        progress.banner(f"Baseline: {args.baseline}")
    if getattr(args, "suppressions", None):
        progress.banner(f"Suppressions: {args.suppressions}")

    orchestrator = SastOrchestrator(
        config=sast_cfg,
        no_sast=args.no_sast,
        no_sca=args.no_sca,
        no_secrets=args.no_secrets,
        llm_client=sast_client,
        enable_llm=not args.no_llm,
        fail_sast_on=args.fail_sast_on,
        progress=progress,
    )
    summary = orchestrator.run(
        target=args.target,
        output_pdf=args.output,
        write_json=True,
        write_sarif=bool(getattr(args, "sarif", False)),
        write_baseline_path=getattr(args, "write_baseline", None),
    )

    lines = [
        f"[bold]Target:[/bold] {summary.target}",
        f"[bold]Findings:[/bold] {summary.total_findings}",
        f"[bold]True positives:[/bold] "
        f"{summary.verdict_counts.get('TRUE_POSITIVE', 0)}",
        f"[bold]Duration:[/bold] {summary.duration_seconds:.1f}s",
    ]
    if summary.filtered_findings_count:
        lines.append(
            f"[bold]Filtered:[/bold] "
            f"{summary.filtered_findings_count} "
            f"(baseline, suppressions, or dedup)"
        )
    if summary.threshold_hit:
        lines.append(
            f"[bold red]Threshold hit "
            f"({args.fail_sast_on})[/bold red]"
        )
    console.print(Panel.fit(
        "\n".join(lines),
        title="SAST Complete",
        border_style="cyan",
    ))
    return _threshold_exit_code(summary, args, "SAST")


async def run_dast(
    args,
    dast_cfg,
    dast_client: Optional[Any],
    auth_cfg=None,
) -> int:
    from core.exceptions import TargetUnreachable

    progress = ProgressReporter(verbose=args.verbose)
    progress.banner(f"DAST scan: {args.target}")
    if auth_cfg is not None:
        progress.banner(
            f"Authenticated scan "
            f"(config: {Path(auth_cfg.source_path).name})"
        )
    if args.fail_dast_on:
        progress.banner(
            f"Fail threshold: {args.fail_dast_on} "
            f"(checked after the scan completes)"
        )

    formats: Set[str] = args.report_format or {"pdf"}
    scanner = DastScanner(
        config=dast_cfg,
        llm_client=dast_client,
        fail_dast_on=args.fail_dast_on,
        auth=auth_cfg,
        progress=progress,
    )

    try:
        summary = await scanner.scan(
            target_url=args.target,
            scan_type=args.scan_type,
            output_pdf=args.output if "pdf" in formats else None,
            write_html="html" in formats,
            write_json="json" in formats,
            write_pdf="pdf" in formats,
        )
    except TargetUnreachable as e:
        console.print(
            f"[bold red]Target unreachable:[/bold red] {e}"
        )
        return EXIT_THRESHOLD
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        return EXIT_THRESHOLD

    lines = [
        f"[bold]Target:[/bold] {summary.target}",
        f"[bold]Pages scanned:[/bold] {summary.pages_scanned}",
        f"[bold]Findings:[/bold] {summary.total_findings}",
        f"[bold]Formats:[/bold] {', '.join(sorted(formats))}",
        f"[bold]Duration:[/bold] {summary.duration_seconds:.0f}s",
    ]
    if summary.authenticated:
        lines.append(
            f"[bold]Authenticated:[/bold] yes "
            f"({Path(summary.auth_config_path).name})"
        )
    if summary.threshold_hit:
        lines.append(
            f"[bold red]Threshold hit "
            f"({args.fail_dast_on})[/bold red]"
        )
    console.print(Panel.fit(
        "\n".join(lines),
        title="DAST Complete",
        border_style="magenta",
    ))
    return _threshold_exit_code(summary, args, "DAST")


async def run_dast_bulk(
    args, dast_cfg, dast_client: Optional[Any],
) -> int:
    from dast.bulk_runner import BulkDastRunner
    progress = ProgressReporter(verbose=args.verbose)
    progress.banner(f"Bulk DAST: {args.targets_file}")
    if args.fail_dast_on:
        progress.banner(
            f"Fail threshold per target: {args.fail_dast_on}"
        )
    formats: Set[str] = args.report_format or {"pdf"}

    # FIX: pass the failure-retry policy through so a persistent
    # failure is not retried forever by default. Both flags are
    # opt-in; without them, behaviour is unchanged.
    runner = BulkDastRunner(
        config=dast_cfg,
        llm_client=dast_client,
        progress=progress,
        report_formats=formats,
        fail_dast_on=args.fail_dast_on,
        skip_failed=args.skip_failed,
        max_attempts=args.max_attempts,
    )
    bulk = await runner.run(
        targets_file=Path(args.targets_file),
        resume_file=(
            Path(args.targets_resume) if args.targets_resume else None
        ),
        fail_file=(
            Path(args.targets_fail) if args.targets_fail else None
        ),
        skip_existing_reports=args.skip_existing_reports,
    )

    panel_lines = [
        f"[bold]Targets total:[/bold]  {bulk.total_targets}",
        f"[bold]Succeeded:[/bold]      {bulk.succeeded}",
        f"[bold]Failed:[/bold]         {bulk.failed}",
        f"[bold]Skipped:[/bold]        {bulk.skipped}",
    ]
    if bulk.skipped_failed:
        panel_lines.append(
            f"[bold]Skipped-failed:[/bold] {bulk.skipped_failed}"
        )
    panel_lines.extend([
        f"[bold]Threshold hit:[/bold]  "
        f"{'yes' if bulk.threshold_hit else 'no'}",
        f"[bold]Formats:[/bold]        "
        f"{', '.join(sorted(formats))}",
        f"[bold]Duration:[/bold]       {bulk.duration_seconds:.0f}s",
    ])
    console.print(Panel.fit(
        "\n".join(panel_lines),
        title="Bulk DAST Complete",
        border_style="magenta",
    ))
    if bulk.threshold_hit:
        if args.no_fail:
            console.print(
                f"[yellow]At least one target hit threshold "
                f"({args.fail_dast_on}); --no-fail set, exiting 0."
                f"[/yellow]"
            )
            return EXIT_OK
        console.print(
            f"[bold red]At least one target hit threshold "
            f"({args.fail_dast_on}); exiting {EXIT_THRESHOLD}."
            f"[/bold red]"
        )
        return EXIT_THRESHOLD
    return EXIT_OK


async def run_all(
    args,
    sast_cfg,
    dast_cfg,
    sast_client: Optional[Any],
    dast_client: Optional[Any],
) -> int:
    console.print("[bold]Phase 1: SAST[/bold]")
    sast_orch = SastOrchestrator(
        config=sast_cfg,
        no_sast=args.no_sast,
        no_sca=args.no_sca,
        no_secrets=args.no_secrets,
        llm_client=sast_client,
        enable_llm=not args.no_llm,
        fail_sast_on=args.fail_sast_on,
    )
    sast_summary = sast_orch.run(
        target=args.target,
        output_pdf=None,
        write_json=False,
        write_sarif=bool(getattr(args, "sarif", False)),
        write_baseline_path=getattr(args, "write_baseline", None),
    )

    console.print("[bold]Phase 2: DAST[/bold]")
    dast_target = args.dast_url or args.target
    if not dast_target.startswith(("http://", "https://")):
        console.print(
            "[yellow]Target is not a URL and --dast-url not set; "
            "skipping DAST in 'all' mode.[/yellow]"
        )
        dast_summary = None
    else:
        formats: Set[str] = args.report_format or {"pdf"}
        scanner = DastScanner(
            config=dast_cfg,
            llm_client=dast_client,
            fail_dast_on=args.fail_dast_on,
            auth=None,
            progress=ProgressReporter(verbose=args.verbose),
        )
        dast_summary = await scanner.scan(
            target_url=dast_target,
            scan_type=args.scan_type,
            output_pdf=None,
            write_html="html" in formats,
            write_json="json" in formats,
            write_pdf="pdf" in formats,
        )

    console.print("[bold]Phase 3: Correlation[/bold]")
    correlator = Correlator(llm_client=dast_client or sast_client)
    combined = correlator.correlate(sast_summary, dast_summary)

    out = Path(args.output or "./reports/combined_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(combined.to_json(), encoding="utf-8")

    console.print(Panel.fit(
        f"[bold]SAST findings:[/bold] {len(sast_summary.findings)}\n"
        f"[bold]DAST findings:[/bold] "
        f"{len(dast_summary.findings) if dast_summary else 0}\n"
        f"[bold]Combined:[/bold] {combined.total_findings}\n"
        f"[bold]Output:[/bold] {out}",
        title="Combined Complete",
        border_style="green",
    ))

    sast_hit = getattr(sast_summary, "threshold_hit", False)
    dast_hit = bool(
        dast_summary
        and getattr(dast_summary, "threshold_hit", False)
    )
    if sast_hit or dast_hit:
        which = []
        if sast_hit:
            which.append(f"SAST ({args.fail_sast_on})")
        if dast_hit:
            which.append(f"DAST ({args.fail_dast_on})")
        if args.no_fail:
            console.print(
                f"[yellow]Threshold reached by "
                f"{' and '.join(which)}; --no-fail set, exiting 0."
                f"[/yellow]"
            )
            return EXIT_OK
        console.print(
            f"[bold red]Threshold reached by "
            f"{' and '.join(which)}; "
            f"exiting {EXIT_THRESHOLD}.[/bold red]"
        )
        return EXIT_THRESHOLD
    return EXIT_OK


def run_image(args, sast_cfg) -> int:
    """Scan a container image reference or saved image tar with Trivy."""
    from collections import Counter
    from datetime import datetime, timezone

    from core.models import ScanSummary
    from sast.runners.image_runner import ImageRunner

    progress = ProgressReporter(verbose=args.verbose)
    progress.banner(f"Container image scan: {args.target}")
    if not ImageRunner.is_available():
        console.print(
            "[red]Trivy is required for image scanning.[/red]"
        )
        return EXIT_USAGE

    from shared.image_ref import normalize_image_ref
    try:
        image_target = normalize_image_ref(args.target)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        return EXIT_USAGE
    try:
        findings = ImageRunner(
            scan_timeout=int(getattr(sast_cfg, "sca_scan_timeout", 1800)),
        ).run(image_target)
    except Exception as e:
        console.print(f"[red]Image scan failed:[/red] {e}")
        return EXIT_THRESHOLD

    summary = ScanSummary(
        target=image_target,
        scan_type="image",
        scan_date=datetime.now(timezone.utc).isoformat(),
        findings=findings,
        raw_findings_count=len(findings),
        llm_provider="none",
    )
    summary.recompute_counts()

    orchestrator = SastOrchestrator(
        config=sast_cfg, no_sast=True, no_sca=True, no_secrets=True,
        enable_llm=False,
        fail_sast_on=args.fail_sast_on,
        progress=progress,
    )
    pdf_path = args.output or f"image-scan-{datetime.now(timezone.utc):%Y%m%d%H%M%S}.pdf"
    formats = args.report_format or {"pdf"}
    if "pdf" in formats:
        orchestrator._write_pdf(summary, pdf_path)
    if "json" in formats:
        orchestrator._write_json(summary, pdf_path)
    if getattr(args, "sarif", False):
        orchestrator._write_sarif(summary, pdf_path)

    console.print(
        f"[bold]Image:[/bold] {args.target}\n"
        f"[bold]Findings:[/bold] {summary.total_findings}"
    )
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        if summary.severity_counts.get(sev):
            console.print(f"  {sev}: {summary.severity_counts[sev]}")
    threshold = getattr(args, "fail_sast_on", None)
    if threshold and summary.total_findings:
        from shared.severity import meets_or_exceeds
        if any(meets_or_exceeds(f.severity, threshold) for f in findings):
            return EXIT_THRESHOLD
    return EXIT_OK


SEV_RANK = {
    "INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4,
}


def _zip_target(target: str) -> tuple[str, bytes]:
    """Return (filename, zip bytes) for a source path."""
    p = Path(target).resolve()
    if p.is_file() and zipfile.is_zipfile(p):
        return p.name, p.read_bytes()
    buf = io.BytesIO()
    skip = {
        ".git", "node_modules", "__pycache__", ".venv", "venv",
        "build", "dist", ".pytest_cache", ".mypy_cache", ".sast_cache",
    }
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if p.is_file():
            zf.write(p, arcname=p.name)
        else:
            for path in p.rglob("*"):
                if not path.is_file() or any(part in skip for part in path.parts):
                    continue
                zf.write(path, arcname=str(path.relative_to(p)))
    return f"{p.name or 'source'}.zip", buf.getvalue()


def run_api_mode(args) -> int:
    """Run the scan through the Fusen REST API so results are stored in the DB."""
    base = args.server.rstrip("/") + "/api/v1"
    headers = {"Authorization": "Bearer " + args.api_key.strip()}
    client = httpx.Client(base_url=base, headers=headers, timeout=300)
    extra = {}
    if args.org_id:
        extra["org_id"] = args.org_id

    try:
        try:
            client.get("/auth/me").raise_for_status()
        except Exception as exc:
            console.print(f"[red]API authentication failed:[/red] {exc}")
            return EXIT_USAGE

        scan_type = args.mode
        if args.mode in ("sast", "sca", "secrets"):
            filename, data = _zip_target(args.target)
            resp = client.post(
                "/scans/upload",
                files={"file": (filename, data, "application/zip")},
                data={"scan_type": scan_type, "repo_name": args.repo_name, **extra},
            )
        elif args.mode == "dast":
            resp = client.post(
                "/scans/url",
                json={
                    "url": args.target,
                    "scan_type": "dast",
                    "repo_name": args.repo_name,
                    "scan_config": {"profile": getattr(args, "profile", "normal")},
                    **extra,
                },
            )
        elif args.mode == "image":
            resp = client.post(
                "/scans/image",
                json={
                    "image_ref": image_target,
                    "repo_name": args.repo_name,
                    **extra,
                },
            )
        else:
            target_url = getattr(args, "dast_url", None) or args.target
            filename, data = _zip_target(".")
            resp = client.post(
                "/scans/combined",
                files={"file": (filename, data, "application/zip")},
                data={"url": target_url, "repo_name": args.repo_name, **extra},
            )

        if resp.status_code >= 400:
            console.print(f"[red]API error {resp.status_code}:[/red] {resp.text[:500]}")
            return EXIT_USAGE
        created = resp.json()
        scan_id = created.get("id")
        if not scan_id:
            console.print("[red]API did not return a scan id.[/red]")
            return EXIT_USAGE
        console.print(f"[green]Scan queued:[/green] {scan_id}")

        deadline = time.time() + 3600
        status = "queued"
        detail = {}
        while time.time() < deadline:
            detail = client.get(f"/scans/{scan_id}").json()
            status = str(detail.get("status", "")).lower()
            if status in ("completed", "failed", "cancelled"):
                break
            console.print(f"[dim]Status: {status or 'queued'}...[/dim]")
            time.sleep(5)
        else:
            console.print("[red]Timed out waiting for the scan.[/red]")
            return EXIT_THRESHOLD

        if status != "completed":
            console.print(f"[red]Scan {status}:[/red] {detail.get('error_message', '')}")
            return EXIT_THRESHOLD

        summary = detail.get("summary") or {}
        console.print(
            "[green]Scan completed.[/green] Findings: "
            f"{summary.get('total_findings', 0)}"
        )

        formats = ["pdf", "json"]
        if getattr(args, "sarif", False):
            formats.append("sarif")
        out_arg = Path(args.output) if args.output else Path.cwd() / "reports"
        if out_arg.suffix:
            # -o file.pdf -> keep that exact file for PDF and place the
            # other formats next to it with the same stem.
            outdir = out_arg.parent
            stem = out_arg.stem
        else:
            outdir = out_arg
            stem = f"fusen-{scan_id}"
        outdir.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            r = client.get(
                f"/scans/{scan_id}/report", params={"format": fmt},
            )
            if r.status_code == 200:
                target = outdir / f"{stem}.{fmt}"
                target.write_bytes(r.content)
                console.print(f"[green]Report:[/green] {target}")

        counts = summary.get("severity_counts") or {}
        for sev in (args.fail_sast_on, getattr(args, "fail_dast_on", None)):
            if sev and SEV_RANK.get(sev.upper(), -1) >= 0:
                threshold = SEV_RANK[sev.upper()]
                if any(
                    SEV_RANK.get(str(k).upper(), -1) >= threshold
                    and int(v or 0) > 0
                    for k, v in counts.items()
                ):
                    console.print(f"[red]Failed threshold {sev}.[/red]")
                    return EXIT_THRESHOLD
        return EXIT_OK
    finally:
        client.close()


def run_iac_cli(args, sast_cfg) -> int:
    """Local IaC scan with Checkov."""
    from datetime import datetime, timezone
    from core.models import ScanSummary
    from sast.runners.checkov_runner import CheckovRunner

    progress = ProgressReporter(verbose=args.verbose)
    progress.banner(f"IaC scan: {args.target}")
    if not CheckovRunner.is_available():
        console.print("[red]Checkov is required: pip install checkov[/red]")
        return EXIT_USAGE
    try:
        findings = CheckovRunner(
            scan_timeout=int(getattr(sast_cfg, "sca_scan_timeout", 1800)),
        ).run(args.target)
    except Exception as e:
        console.print(f"[red]IaC scan failed:[/red] {e}")
        return EXIT_THRESHOLD
    summary = ScanSummary(
        target=args.target, scan_type="iac",
        scan_date=datetime.now(timezone.utc).isoformat(),
        findings=findings, raw_findings_count=len(findings),
        llm_provider="none",
    )
    summary.recompute_counts()
    orch = SastOrchestrator(
        config=sast_cfg, no_sast=True, no_sca=True, no_secrets=True,
        enable_llm=False, progress=progress,
    )
    out = args.output or "iac_report.pdf"
    orch._write_pdf(summary, out, title="Infrastructure as Code Security Report")
    orch._write_json(summary, out)
    if getattr(args, "sarif", False):
        orch._write_sarif(summary, out)
    console.print(f"[green]IaC findings:[/green] {len(findings)}")
    return EXIT_OK


def _derive_repo_name(args) -> str:
    """Default target name for non-SAST scans."""
    from urllib.parse import urlparse

    target = str(getattr(args, "target", "") or "")
    if args.mode in ("dast", "all"):
        url = str(getattr(args, "dast_url", "") or "") or target
        return (urlparse(url).netloc or url or "dast-target")[:512]
    if args.mode == "image":
        name = target.rstrip("/").split("/")[-1].split(":")[0]
        return (name or "image-target")[:512]
    if args.mode == "iac":
        return (Path(target).name or "iac-target")[:512]
    if args.mode in ("sca", "secrets"):
        return (Path(target).name or args.mode)[:512]
    return (target or args.mode)[:512]


RECORDER_SCRIPT = r"""
(() => {
  function css(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id) return "#" + CSS.escape(el.id);
    for (const attr of ["data-testid", "name", "aria-label"]) {
      const v = el.getAttribute(attr);
      if (v) return el.tagName.toLowerCase() + "[" + attr + "=" + JSON.stringify(v) + "]";
    }
    const cls = (el.className || "").toString().trim().split(/\s+/).filter(Boolean);
    if (cls.length) return el.tagName.toLowerCase() + "." + cls.map(CSS.escape).join(".");
    return el.tagName.toLowerCase();
  }
  document.addEventListener("click", (e) => {
    window.fusenRecord({ type: "click", selector: css(e.target) });
  }, true);
  document.addEventListener("input", (e) => {
    const el = e.target, tag = el.tagName.toLowerCase();
    if (tag === "input" || tag === "textarea") {
      if (el.type === "password") { window.fusenRecord({ type: "fill", selector: css(el), value: "${env:FUSEN_PASS}" }); return; }
      window.fusenRecord({ type: "fill", selector: css(el), value: el.value });
    }
  }, true);
  document.addEventListener("change", (e) => {
    const el = e.target, tag = el.tagName.toLowerCase();
    if (tag === "select") {
      window.fusenRecord({ type: "select", selector: css(el), value: el.value });
    } else if (tag === "input" && (el.type === "checkbox" || el.type === "radio")) {
      window.fusenRecord({ type: "check", selector: css(el) });
    }
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter") window.fusenRecord({ type: "press", selector: css(e.target), key: "Enter" });
  }, true);
})();
"""


def record_login(args) -> int:
    """Open a local browser, record login interactions, write an auth config."""
    import json
    import yaml

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        console.print("[red]Playwright is required: pip install playwright && playwright install chromium[/red]")
        return EXIT_USAGE

    steps: list[dict] = [{"type": "navigate", "url": args.target}]
    final_url = ""

    def record(step: dict) -> None:
        clean = {k: v for k, v in step.items() if v not in (None, "")}
        selector = clean.get("selector", "")
        if not selector:
            return
        if clean.get("type") == "fill":
            steps[:] = [s for s in steps if not (
                s.get("selector") == selector
                and s.get("type") in ("fill", "click"))]
        if clean not in steps:
            steps.append(clean)
        console.print(f"[dim]recorded: {json.dumps(clean)}[/dim]")

    console.print(
        "[bold]Fusen login recorder[/bold]\n"
        f"Opening [cyan]{args.target}[/cyan]. Log in in the browser window, "
        "then press Enter here to finish. Password values are not recorded."
    )

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            page = browser.new_page()
            page.expose_function("fusenRecord", record)
            page.add_init_script(RECORDER_SCRIPT)
            page.goto(args.target, wait_until="domcontentloaded")
            try:
                input("Login complete? Press Enter to finish recording... ")
            except EOFError:
                pass
            final_url = page.url
            browser.close()
    except Exception as exc:
        console.print(f"[red]Recorder failed:[/red] {exc}")
        return EXIT_THRESHOLD

    from urllib.parse import urlparse
    success_path = urlparse(final_url).path or "/"
    steps.append({"type": "expect_url", "url": success_path})
    if success_path == (urlparse(args.target).path or "/"):
        console.print(
            "[yellow]Warning: final page path equals the login path, so "
            "the recorded success check cannot prove login worked. Edit "
            "success.url_contains in the saved file to a post-login path "
            "(e.g. /dashboard).[/yellow]"
        )
    out = Path(args.output or "fusen-recorded-auth.yaml")
    auth = {
        "auth": {
            "type": "recorded",
            "login": {
                "password": "${env:FUSEN_PASS}",
                "success": {"url_contains": success_path},
                "steps": steps,
            },
        },
    }
    out.write_text(yaml.safe_dump(auth, sort_keys=False), encoding="utf-8")
    try:
        out.chmod(0o600)
    except OSError:
        pass
    console.print(
        f"[green]Saved auth config:[/green] {out} (chmod 600)\n"
        "[green]Steps JSON to paste into GUI → Recorded steps:[/green]\n"
        f"{json.dumps(steps, indent=2)}\n"
        "[yellow]Set FUSEN_PASS before scanning (password value was not recorded), review the success path, "
        "and do not commit the file.[/yellow]"
    )
    return EXIT_OK


def _normalize_args(args) -> None:
    """Apply CLI aliases/unified flags. Pure; unit-tested."""
    if getattr(args, "fail_on", None):
        args.fail_sast_on = args.fail_sast_on or args.fail_on
        args.fail_dast_on = args.fail_dast_on or args.fail_on
    if "sarif" in (getattr(args, "report_format", None) or set()):
        args.sarif = True
    if args.mode == "sca":
        args.no_sast, args.no_sca, args.no_secrets = True, False, True
    elif args.mode == "secrets":
        args.no_sast, args.no_sca, args.no_secrets = True, True, False


# --- Automatic external-tool setup (CLI) -----------------------------------
# pip cannot install native binaries, so `fusen setup` does it: pinned
# Trivy/Gitleaks release tarballs (SHA-256 verified against the release
# checksums file) into ~/.local/bin, pip tools into this environment, and
# Playwright Chromium. Same pinned versions as the Docker worker image.
_TOOL_VERSIONS = {"trivy": "0.71.2", "gitleaks": "8.21.2"}


def _tool_asset(tool: str) -> tuple[str, str] | None:
    """(download_url, checksums_url) for this platform, or None."""
    import platform
    system, machine = platform.system(), platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    v = _TOOL_VERSIONS[tool]
    if tool == "trivy":
        os_name = {"Linux": "Linux", "Darwin": "macOS"}.get(system)
        if not os_name:
            return None
        arch = "ARM64" if arm else "64bit"
        asset = f"trivy_{v}_{os_name}-{arch}.tar.gz"
        root = f"https://github.com/aquasecurity/trivy/releases/download/v{v}"
        return f"{root}/{asset}", f"{root}/trivy_{v}_checksums.txt"
    os_name = {"Linux": "linux", "Darwin": "darwin"}.get(system)
    if not os_name:
        return None
    arch = "arm64" if arm else "x64"
    asset = f"gitleaks_{v}_{os_name}_{arch}.tar.gz"
    root = f"https://github.com/gitleaks/gitleaks/releases/download/v{v}"
    return f"{root}/{asset}", f"{root}/gitleaks_{v}_checksums.txt"


def _install_binary(tool: str, dest_dir: Path) -> bool:
    import hashlib, tarfile, tempfile, urllib.request
    urls = _tool_asset(tool)
    if not urls:
        print(f"{tool}: unsupported platform; install manually")
        return False
    url, sums_url = urls
    asset = url.rsplit("/", 1)[-1]
    try:
        sums = urllib.request.urlopen(sums_url, timeout=60).read().decode()
        expected = next(
            (ln.split()[0] for ln in sums.splitlines() if asset in ln), None)
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / asset
            urllib.request.urlretrieve(url, archive)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            if expected and digest != expected:
                print(f"{tool}: CHECKSUM MISMATCH, not installing")
                return False
            with tarfile.open(archive) as tar:
                member = next(m for m in tar.getmembers()
                              if Path(m.name).name == tool and m.isfile())
                src = tar.extractfile(member)
                dest = dest_dir / tool
                dest.write_bytes(src.read())
                dest.chmod(0o755)
        print(f"{tool} {_TOOL_VERSIONS[tool]} -> {dest_dir / tool} (sha256 ok)")
        return True
    except Exception as e:
        print(f"{tool}: install failed: {type(e).__name__}: {e}")
        return False


def run_setup(args) -> int:
    """Install every external tool the CLI needs, automatically."""
    import shutil, subprocess
    dest_dir = Path.home() / ".local" / "bin"
    dest_dir.mkdir(parents=True, exist_ok=True)
    ok = True
    for tool in ("trivy", "gitleaks"):
        existing = shutil.which(tool) or (
            str(Path.home() / ".local" / "bin" / tool)
            if (Path.home() / ".local" / "bin" / tool).exists() else None)
        if existing:
            print(f"{tool}: already installed ({existing})")
        else:
            ok = _install_binary(tool, dest_dir) and ok
    pip_tools = [t for t in ("semgrep",)  # Community SAST = Semgrep only
                 if not shutil.which(t)]
    if pip_tools:
        print("pip installing:", ", ".join(pip_tools))
        r = subprocess.run([sys.executable, "-m", "pip", "install", *pip_tools])
        ok = (r.returncode == 0) and ok
    print("installing Playwright Chromium (DAST browser)...")
    r = subprocess.run([sys.executable, "-m", "playwright",
                        "install", "chromium"])
    ok = (r.returncode == 0) and ok
    if str(dest_dir) not in os.environ.get("PATH", ""):
        print(f"NOTE: add {dest_dir} to PATH:  export PATH=\"$HOME/.local/bin:$PATH\"")
    print("setup:", "complete — run `fusen doctor`" if ok else "finished with errors")
    return EXIT_OK if ok else EXIT_THRESHOLD


def run_doctor(args) -> int:
    """Check external tools the scanners shell out to."""
    import shutil, subprocess
    ok = True
    # Bandit/gosec/Brakeman/Checkov are Enterprise-only tools.
    for tool, required in (("trivy", True), ("gitleaks", True),
                           ("semgrep", True), ("git", True)):
        path = shutil.which(tool) or (
            str(Path.home() / ".local" / "bin" / tool)
            if (Path.home() / ".local" / "bin" / tool).exists() else None)
        label = "required" if required else "optional"
        print(f"{tool} ({label}): {path or 'NOT FOUND'}")
        ok = ok and (bool(path) or not required)
    if not ok:
        print("Run `fusen setup` to install missing tools automatically.")
    print(f"python: {sys.version.split()[0]}")
    print("doctor:", "ok" if ok else "missing tools (see above)")
    return EXIT_OK if ok else EXIT_THRESHOLD


def run_init(args) -> int:
    """Write starter suppressions file; never overwrite."""
    target = Path(args.target or ".")
    dest = target / "sast-suppressions.yaml"
    if dest.exists():
        print(f"{dest} already exists; not overwriting")
        return EXIT_OK
    dest.write_text(
        "# Fusen suppressions — one entry per accepted finding.\n"
        "# - rule_id: example.rule\n#   path: src/example.py\n"
        "#   reason: accepted risk, ticket SEC-123\n", encoding="utf-8")
    print(f"wrote {dest}")
    return EXIT_OK


def run_update_data(args) -> int:
    """Refresh scanner data (Trivy/Retire) once, then exit."""
    from cloud.worker.data_refresh import refresh_all
    report = asyncio.run(refresh_all(force=True))
    print(report)
    return EXIT_OK if report.get("ok", True) else EXIT_THRESHOLD



def _ensure_local_bin_on_path() -> None:
    """`fusen setup` installs Trivy/Gitleaks into ~/.local/bin, which is
    not on PATH on every machine. Prepend it for this process so doctor,
    the scan runners and update-data (bare `trivy`) all find the tools
    without the user editing their shell profile."""
    local_bin = str(Path.home() / ".local" / "bin")
    parts = os.environ.get("PATH", "").split(os.pathsep)
    if local_bin not in parts:
        os.environ["PATH"] = local_bin + os.pathsep + os.environ.get("PATH", "")

def main() -> int:
    _ensure_local_bin_on_path()
    parser = build_parser()
    args = parser.parse_args()
    setup_logging(args.verbose)
    _verify_edition()
    _normalize_args(args)
    if getattr(args, "quiet", False):
        console.quiet = True
    if args.mode == "record-login":
        return record_login(args)
    if args.mode == "setup":
        return run_setup(args)
    if args.mode == "doctor":
        return run_doctor(args)
    if args.mode == "init":
        return run_init(args)
    if args.mode == "update-data":
        return run_update_data(args)

    args.repo_name = (args.repo_name or "").strip()
    if False and args.mode == "sast" and not args.repo_name:
        console.print(
            "[red]--repo-name is required for SAST (or set "
            "FUSEN_REPO_NAME). It groups scans and findings in the "
            "dashboard.[/red]"
        )
        return EXIT_USAGE
    if not args.repo_name:
        args.repo_name = _derive_repo_name(args)
        console.print(
            f"[dim]Using derived repository name: {args.repo_name}[/dim]"
        )
    if bool(args.server) != bool(args.api_key):
        console.print(
            "[red]--server and --api-key must be supplied together. "
            "Generate a key in the web GUI (Account -> API keys).[/red]"
        )
        return EXIT_USAGE
    if args.server:
        return run_api_mode(args)
    console.print(
        "[yellow]Local mode: results are written to files only and are "
        "NOT stored in the cloud database. To save scans in the DB and use "
        "the dashboard, pass --server <url> --api-key <key>.[/yellow]"
    )

    if args.mode in ("sast", "sca", "secrets", "all", "image", "iac") and not args.target:
        console.print(
            "[red]'target' is required for sast/all/image modes.[/red]"
        )
        return EXIT_USAGE
    if args.mode == "dast" and not (args.target or args.targets_file):
        console.print(
            "[red]'target' or '--targets-file' is required "
            "for dast mode.[/red]"
        )
        return EXIT_USAGE
    if args.targets_file and args.mode != "dast":
        console.print(
            "[red]--targets-file is only valid with mode "
            "'dast'.[/red]"
        )
        return EXIT_USAGE

    if args.auth_config and args.targets_file:
        console.print(
            "[red]--auth-config is not supported with "
            "--targets-file.[/red]"
        )
        return EXIT_USAGE
    if args.auth_config and args.mode != "dast":
        console.print(
            "[red]--auth-config is only valid in 'dast' mode."
            "[/red]"
        )
        return EXIT_USAGE

    if args.baseline and args.mode == "dast":
        console.print(
            "[red]--baseline is only valid in 'sast' or 'all' "
            "modes.[/red]"
        )
        return EXIT_USAGE
    if args.write_baseline and args.mode == "dast":
        console.print(
            "[red]--write-baseline is only valid in 'sast' or "
            "'all' modes.[/red]"
        )
        return EXIT_USAGE
    if args.suppressions and args.mode == "dast":
        console.print(
            "[red]--suppressions is only valid in 'sast' or 'all' "
            "modes.[/red]"
        )
        return EXIT_USAGE
    if args.sarif and args.mode == "dast":
        console.print(
            "[red]--sarif is only valid in 'sast' or 'all' "
            "modes.[/red]"
        )
        return EXIT_USAGE

    if args.mode == "sast" and args.report_format != {"pdf"}:
        console.print(
            "[yellow]Note: --report-format is ignored in "
            "'sast' mode; SAST always writes PDF + JSON "
            "(add --sarif for SARIF).[/yellow]"
        )

    if args.mode == "sast" and args.fail_dast_on:
        console.print(
            "[yellow]Note: --fail-dast-on is ignored in "
            "'sast' mode.[/yellow]"
        )
    if args.mode == "dast" and args.fail_sast_on:
        console.print(
            "[yellow]Note: --fail-sast-on is ignored in "
            "'dast' mode.[/yellow]"
        )

    if args.no_fail and not (
        args.fail_sast_on or args.fail_dast_on
    ):
        console.print(
            "[yellow]Note: --no-fail has no effect without "
            "--fail-sast-on or --fail-dast-on.[/yellow]"
        )

    # --profile selects one of the three shipped DAST YAMLs. An explicit
    # --dast-config always wins, so custom configs keep working.
    dast_config_path = args.dast_config
    if not dast_config_path:
        if args.profile == "normal":
            dast_config_path = packaged_path("config/dastconfig.yaml")
        else:
            dast_config_path = packaged_path(
                f"config/dastconfig_{args.profile}.yaml"
            )
        if not Path(dast_config_path).exists():
            console.print(
                f"[red]DAST profile config not found:[/red] "
                f"{dast_config_path}"
            )
            return EXIT_USAGE

    try:
        sast_cfg = load_sast_config(args.sast_config)
        dast_cfg = load_dast_config(dast_config_path)
    except ConfigError as e:
        console.print(f"[red]Configuration error:[/red] {e}")
        return EXIT_USAGE

    _apply_overrides(sast_cfg, dast_cfg, args)

    auth_cfg = None
    if args.auth_config:
        from dast.auth import load_auth_config
        try:
            auth_cfg = load_auth_config(args.auth_config)
        except ConfigError as e:
            console.print(f"[red]Auth config error:[/red] {e}")
            return EXIT_USAGE
        console.print(
            f"[green]Auth config loaded:[/green] "
            f"{args.auth_config} (type={auth_cfg.type})"
        )

    sast_client: Optional[Any] = None
    dast_client: Optional[Any] = None

    if args.no_llm:
        console.print(
            "[yellow]LLM disabled by --no-llm for both scanners."
            "[/yellow]"
        )
    else:
        if args.mode in ("sast", "all"):
            sast_client = _build_llm_client_for(
                sast_cfg, "sast", no_llm=False,
            )
        if args.mode in ("dast", "all"):
            dast_client = _build_llm_client_for(
                dast_cfg, "dast", no_llm=False,
            )

    if args.mode == "iac":
        console.print("[red]IaC scanning (Checkov) is an Enterprise "
                      "feature. Community SAST is Semgrep-only.[/red]")
        return EXIT_USAGE
    if args.mode == "image":
        return run_image(args, sast_cfg)
    if args.mode in ("sast", "sca", "secrets"):
        return run_sast(args, sast_cfg, sast_client)
    if args.mode == "dast":
        if args.targets_file:
            return asyncio.run(
                run_dast_bulk(args, dast_cfg, dast_client)
            )
        return asyncio.run(run_dast(
            args, dast_cfg, dast_client, auth_cfg=auth_cfg,
        ))
    return asyncio.run(run_all(
        args, sast_cfg, dast_cfg, sast_client, dast_client,
    ))


if __name__ == "__main__":
    sys.exit(main())