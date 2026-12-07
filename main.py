#!/usr/bin/env python3
"""Unified SAST + DAST CLI."""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any, Optional, Set

from rich.console import Console
from rich.panel import Panel

from config.settings import load_sast_config, load_dast_config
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


_VALID_FORMATS = {"pdf", "html", "json"}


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
            f"Valid: pdf, html, json, all"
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
        prog="securityscanner",
        description="Unified SAST + DAST scanner",
    )
    parser.add_argument(
        "mode", choices=["sast", "dast", "all"],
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
        help="Output PDF path (mode-specific)",
    )

    # Report format (DAST + ALL)
    parser.add_argument(
        "--report-format",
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

    # DAST flags
    parser.add_argument(
        "--scan-type", default="all",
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


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    setup_logging(args.verbose)

    if args.mode in ("sast", "all") and not args.target:
        console.print(
            "[red]'target' is required for sast/all modes.[/red]"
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

    if args.mode == "sast":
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