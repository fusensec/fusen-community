#!/usr/bin/env python3
"""Unified SAST + DAST CLI."""
from __future__ import annotations

import argparse
import asyncio
import io
import os
import pathlib
import sys
import time
import zipfile

def _sanitize_no_proxy(value):  # SAST_OUTPUT_EXIT_NOPROXY
    out=[]
    for e in (value or "").split(","):
        e=e.strip()
        if e.startswith("[") and e.endswith("]") and e.count(":")>=2: e=e[1:-1]
        if e: out.append(e)
    return ",".join(out)
for _k in ("NO_PROXY","no_proxy"):
    if os.environ.get(_k): os.environ[_k]=_sanitize_no_proxy(os.environ[_k])

import httpx
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path
from typing import Any, Optional, Set

# NO_OLLAMA_REPORT_OUTPUT_V2: report path helpers

def _report_base(output, default_stem):
    """Resolve -o as a file base or directory; default ./reports/<stem>_<ts>."""
    from datetime import datetime as _dt
    if not output:
        return Path("./reports") / f"{default_stem}_{_dt.now():%Y%m%d_%H%M%S}"
    p = Path(output)
    if str(output).endswith(("/", "\\")) or p.is_dir():
        return p / default_stem
    if p.suffix.lower() in {".pdf", ".json", ".sarif", ".html"}:
        p = p.with_suffix("")
    return p

def _report_paths(base, formats):
    """Return report file paths for the requested formats."""
    ext = {"pdf": ".pdf", "json": ".json", "sarif": ".sarif",
           "html": ".html", "sbom": ".cdx.json"}
    return [Path(str(base) + ext[f]) if f == "sbom"
            else Path(base).with_suffix(ext[f])
            for f in sorted(formats or {"pdf"}) if f in ext]

def _sanitize_no_proxy(value):
    """Bracket bare IPv6 entries so httpx does not crash on NO_PROXY."""
    out = []
    for entry in (value or "").split(","):
        entry = entry.strip()
        if entry.startswith("[") and entry.endswith("]") and entry.count(":") >= 2:
            entry = entry[1:-1]  # SAST_OUTPUT_EXIT_NOPROXY
        if entry:
            out.append(entry)
    return ",".join(out)



def _get_version() -> str:
    for name in ("fusen-community", "fusen", "fusen-enterprise", "fusen-trial"):
        try:
            return _pkg_version(name)
        except PackageNotFoundError:
            continue
    return "0.1.0a4"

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


_VALID_FORMATS = {"pdf", "html", "json", "sarif", "sbom"}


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
            f"Valid: pdf, html, json, sarif, sbom, all"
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



_COMMANDS = ["sast", "sca", "secrets", "dast", "combine", "all", "image", "iac",
             "record-login", "doctor", "init", "update-data", "setup"]
_ALIASES = {"update": "update-data", "check": "doctor"}
_REMOVED_FLAGS = {
    "--scan-type": "(all checks always run)",
    "--checks": "(all checks always run)",
    "--sarif": "--format sarif",
    "--report-format": "--format",
    "--fail-sast-on": "--fail-on",
    "--fail-dast-on": "--fail-on",
    "--no-fail": "omit --fail-on",
    "--headless": "(headless is the default)",
    "--no-headless": "--headed",
}

class FusenArgumentParser(argparse.ArgumentParser):
    """Parser with command aliases, bulk-DAST rewrite and typo hints."""

    def parse_args(self, args=None, namespace=None):
        argv = list(sys.argv[1:] if args is None else args)
        if not argv:
            self.print_help()
            raise SystemExit(EXIT_OK)
        for token in argv:
            flag = token.split("=", 1)[0]
            if flag in _REMOVED_FLAGS:
                self.error(
                    f"{flag} was removed; use {_REMOVED_FLAGS[flag]} instead"
                )
        if argv[0] in _ALIASES:
            argv[0] = _ALIASES[argv[0]]
        # fusen dast bulk <targets-file> -> internal dast-bulk command
        if len(argv) >= 2 and argv[0] == "dast" and argv[1] == "bulk":
            argv = ["dast-bulk"] + argv[2:]
        # Legacy bulk: fusen dast --targets-file <file> [flags]
        elif argv and argv[0] == "dast" and "--targets-file" in argv:
            i = argv.index("--targets-file")
            if i + 1 < len(argv):
                argv = ["dast-bulk", argv[i + 1]] + argv[1:i] + argv[i + 2:]
        if argv and not argv[0].startswith("-") and argv[0] not in _COMMANDS + ["dast-bulk"]:
            import difflib
            close = difflib.get_close_matches(argv[0], _COMMANDS, n=1)
            hint = f" Did you mean '{close[0]}'?" if close else ""
            self.error(f"unknown command '{argv[0]}'.{hint}")
        parsed = super().parse_args(argv, namespace)
        return _normalize_args(self, parsed)


def _normalize_args(parser, args):
    """Fill legacy attributes downstream code consumes; enforce org rules."""
    defaults = dict(
        target=None, sast_config=packaged_path("config/sastconfig.yaml"), dast_config=None,
        profile="normal", output=None, format={"pdf"}, no_sast=False,
        no_sca=False, no_secrets=False, no_custom_rules=False,
        include_fp=False, baseline=None, write_baseline=None,
        suppressions=None, fail_on=None, checks="all", headed=False,
        auth_config=None, dast_url=None, dast_target=None,
        targets_file=None, targets_resume=None, targets_fail=None,
        skip_existing_reports=False, skip_failed=False, max_attempts=0,
        llm_host=None, llm_model=None, llm_provider=None, no_llm=False,
        repo_name=os.environ.get("FUSEN_REPO_NAME", ""), server="",
        api_key="", org_id=None, verbose=False, quiet=False,
        postman=None, postman_environment=None,
    )
    if getattr(args, "mode", None) == "all":
        args.mode = "combine"
    for key, value in defaults.items():
        if not hasattr(args, key):
            setattr(args, key, value)
    if getattr(args, "dast_target", None) and not args.dast_url:
        args.dast_url = args.dast_target
    # --format -> legacy report_format + sarif bool
    formats = set(args.format or {"pdf"})
    args.sarif = "sarif" in formats
    args.sbom = "sbom" in formats
    args.report_format = formats - {"sarif", "sbom"} or {"pdf"}
    # --fail-on -> legacy thresholds (both phases)
    args.fail_sast_on = args.fail_on
    args.fail_dast_on = args.fail_on
    args.no_fail = False
    # --checks -> internal scan_type (flag itself removed)
    args.scan_type = "all"  # all checks always run
    # headless default; --headed shows the browser
    args.headless = False if args.headed else None
    # API key from env when flag omitted
    if not args.api_key:
        args.api_key = os.environ.get("FUSEN_API_KEY", "")
    # Org rules: Community defaults to the default org, never required.
    # Enterprise requires --org-id only for server API scans.
    if _EDITION == "community":
        if not args.org_id:
            args.org_id = "default"
    else:
        if args.server and args.api_key and not args.org_id:
            parser.error(
                "--org-id is required for Enterprise server scans "
                "(--server + --api-key given)"
            )
        args.org_id = args.org_id or ""
    # phase-selection-normalize
    if args.mode == "sca":
        args.no_sast, args.no_sca, args.no_secrets = True, False, True
    elif args.mode == "secrets":
        args.no_sast, args.no_sca, args.no_secrets = True, True, False
    return args


def build_parser() -> argparse.ArgumentParser:
    parser = FusenArgumentParser(
        prog="fusen",
        description="Unified SAST + DAST scanner",
        epilog=(
            "Examples:\n"
            "  fusen sast ./src --fail-on high\n"
            "  fusen dast https://example.com --profile quick\n"
            "  fusen dast bulk targets.txt --skip-failed\n"
            "  fusen combine ./src https://example.com\n"
            "  fusen doctor\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {_get_version()}")
    sub = parser.add_subparsers(dest="mode", metavar="{sast,sca,secrets,dast,combine,image,iac,record-login,doctor,init,update-data,setup}")

    def common(p, *, server=True):
        p.add_argument("-o", "--output", default=None,
                       help="Output report path (YAML for record-login)")
        p.add_argument("--format", default={"pdf"}, type=_parse_report_formats,
                       metavar="FMT",
                       help="Comma-separated: pdf,html,json,sarif,sbom or all. Default: pdf")
        p.add_argument("--fail-on", default=None, type=_parse_fail_severity,
                       metavar="LEVEL",
                       help="Exit non-zero if any finding at LEVEL or higher "
                            "(critical|high|medium|low). Omit to never fail.")
        p.add_argument("--quiet", action="store_true")
        p.add_argument("-v", "--verbose", action="store_true")
        p.add_argument("--repo-name", default=os.environ.get("FUSEN_REPO_NAME", ""),
                       help="Repository / target name (or FUSEN_REPO_NAME)")
        if server:
            p.add_argument("--server", default="",
                           help="Fusen server URL; with API key, scan via API")
            p.add_argument("--api-key", default="",
                           help="API key (or FUSEN_API_KEY env). Requires --server")
            p.add_argument("--org-id", default=None,
                           help="Organisation UUID" + (
                               " (default: default org)" if _EDITION == "community"
                               else " (required with --server + --api-key)"))
        return p

    def llm(p):
        p.add_argument("--llm-host", default=None)
        p.add_argument("--llm-model", default=None)
        p.add_argument("--llm-provider", default=None, choices=["ollama", "openai"])
        p.add_argument("--no-llm", action="store_true",
                       help="Disable LLM enrichment")
        return p

    def sast_flags(p):
        p.add_argument("-cs", "--sast-config", default=packaged_path("config/sastconfig.yaml"))
        p.add_argument("--no-sast", action="store_true", help="Skip Semgrep phase")
        p.add_argument("--no-sca", action="store_true", help="Skip Trivy phase")
        p.add_argument("--no-secrets", action="store_true", help="Skip Gitleaks phase")
        p.add_argument("--no-custom-rules", action="store_true")
        p.add_argument("--include-fp", action="store_true",
                       help="Include false positives in PDF")
        p.add_argument("--baseline", default=None, metavar="PATH")
        p.add_argument("--write-baseline", default=None, metavar="PATH")
        p.add_argument("--suppressions", default=None, metavar="PATH")
        return p

    def dast_flags(p, *, auth=True):
        p.add_argument("-cd", "--dast-config", default=None,
                       help="Explicit DAST YAML; overrides --profile")
        p.add_argument("--profile", choices=("quick", "normal"), default="normal",
                       help="DAST profile (default: normal)")
        p.add_argument("--headed", action="store_true",
                       help="Show browser (headless is the default)")
        if auth:
            p.add_argument("--auth-config", default=None, metavar="PATH",
                           help="YAML describing how to authenticate")
        
        return p

    p = sub.add_parser("sast", help="SAST + SCA + secrets (all phases)")
    p.add_argument("target", help="File/directory to scan")
    sast_flags(p); llm(p); common(p)

    for name, help_text in (("sca", "Dependency / vulnerable-library scan only"),
                            ("secrets", "Secret scan only")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("target", help="File/directory to scan")
        p.add_argument("-cs", "--sast-config", default=packaged_path("config/sastconfig.yaml"))
        llm(p); common(p)

    p = sub.add_parser("dast", help="DAST single target (bulk: fusen dast bulk <file>)")
    p.add_argument("target", help="Target URL")
    dast_flags(p); llm(p); common(p)

    p = sub.add_parser("dast-bulk", help="Bulk DAST (use: fusen dast bulk <file>)")
    p.add_argument("targets_file", help="File with one target URL per line")
    p.add_argument("--resume", "--targets-resume", dest="targets_resume",
                   default=None, help="Override resume file path")
    p.add_argument("--targets-fail", default=None,
                   help="Override failed-targets file path")
    p.add_argument("--skip-existing", "--skip-existing-reports",
                   dest="skip_existing_reports", action="store_true",
                   help="Skip targets that already have a report")
    p.add_argument("--skip-failed", action="store_true",
                   help="Skip targets failed in a prior run")
    p.add_argument("--max-attempts", type=int, default=0, metavar="N",
                   help="Retry failed target up to N times total (0 = forever)")
    dast_flags(p, auth=False); llm(p); common(p)

    p = sub.add_parser("combine", aliases=["all"], help="SAST + DAST combined")
    p.add_argument("target", help="File/directory to scan")
    p.add_argument("dast_target", nargs="?", default=None,
                   help="URL to run DAST against")
    p.add_argument("--dast-url", default=None, metavar="URL",
                   help="URL to run DAST against (alternative to positional)")
    sast_flags(p); dast_flags(p); llm(p); common(p)

    p = sub.add_parser("image", help="Container image scan")
    p.add_argument("target", help="Image ref or saved tar")
    p.add_argument("-cs", "--sast-config", default=packaged_path("config/sastconfig.yaml"))
    llm(p); common(p)

    p = sub.add_parser("iac", help="Infrastructure-as-Code scan" +
                       (" (Enterprise)" if _EDITION == "community" else ""))
    p.add_argument("target", help="File/directory to scan")
    p.add_argument("-cs", "--sast-config", default=packaged_path("config/sastconfig.yaml"))
    llm(p); common(p)

    p = sub.add_parser("record-login", help="Record a login flow to auth YAML")
    p.add_argument("target", help="Login URL")
    p.add_argument("-o", "--output", default=None, help="Output YAML path")
    p.add_argument("-v", "--verbose", action="store_true")

    for name, help_text in (
        ("doctor", "Check required external tools"),
        ("init", "Write a starter fusen.yaml"),
        ("update-data", "Refresh vulnerability data (Trivy/Retire)"),
        ("setup", "Install external tools (Semgrep, Trivy, Gitleaks, Chromium)"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("-v", "--verbose", action="store_true")
        if name == "init":
            p.add_argument("-o", "--output", default=None,
                           help="Output path (default: fusen.yaml)")
    # Hide internal dast-bulk from help (use: fusen dast bulk <file>)
    try:
        sub._choices_actions = [
            a for a in sub._choices_actions if a.dest != "dast-bulk"
        ]
    except Exception:
        pass
    return parser


def run_doctor(args) -> int:
    import shutil
    required = ["trivy", "gitleaks", "semgrep", "git"]
    optional = (["bandit", "gosec", "brakeman", "checkov"]
                if _EDITION == "enterprise" else [])
    ok = True
    for tool in required:
        path = shutil.which(tool) or next((str(c) for c in (Path(sys.executable).parent/tool, Path.home()/".local"/"bin"/tool) if c.exists()), None)  # NO_OLLAMA_REPORT_OUTPUT
        print(f"{tool} (required): {path or 'NOT FOUND'}")
        ok = ok and bool(path)
    for tool in optional:
        print(f"{tool} (optional): {shutil.which(tool) or 'not found'}")
    print(f"python: {sys.version.split()[0]}")
    print("doctor: ok" if ok else "doctor: FAILED — run `fusen setup`")
    return EXIT_OK if ok else EXIT_THRESHOLD



# SETUP_PARTIAL_SARIF: helpers (pure, unit-tested)
def _run_setup_steps(steps):
    """Run every (name, callable) step; collect failures, never stop early."""
    failures=[]
    for name, fn in steps:
        try:
            rc=fn()
        except Exception as e:
            print(f"setup: {name} FAILED: {e}"); failures.append(name); continue
        if rc:
            print(f"setup: {name} FAILED (exit {rc})"); failures.append(name)
        else:
            print(f"setup: {name} ok")
    return failures

def _sast_format_flags(formats):
    fmts=set(formats or {"pdf"})
    return {"write_pdf":"pdf" in fmts,"write_json":"json" in fmts,
            "write_sarif":"sarif" in fmts}

def _incomplete_warnings(warnings):  # SAST_OUTPUT_EXIT_NOPROXY
    keys=("unavailable","failed","not found","missing")
    return [w for w in (warnings or []) if "llm" not in str(w).lower()
            and any(k in str(w).lower() for k in keys)]

def _install_binary_tool(name, version, asset_by_platform, repo):
    """Download pinned release binary to ~/.local/bin; skip if present."""
    import platform, shutil, subprocess, tarfile, tempfile, urllib.request
    existing=Path.home()/".local"/"bin"/name
    if existing.exists():
        try:
            out=subprocess.run([str(existing),"--version"],capture_output=True,text=True,timeout=10).stdout+subprocess.run([str(existing),"version"],capture_output=True,text=True,timeout=10).stdout
        except Exception: out=""
        if version in out:
            print(f"{name} {version} already installed"); return 0
        print(f"{name} old version, upgrading to {version}")
    key=(platform.system().lower(), platform.machine().lower())
    asset=asset_by_platform.get(key)
    if not asset:
        print(f"{name}: no prebuilt asset for {key}; install manually"); return 1
    url=f"https://github.com/{repo}/releases/download/v{version}/{asset}"
    dest_dir=Path.home()/".local"/"bin"; dest_dir.mkdir(parents=True,exist_ok=True)
    print(f"downloading {name} {version}...")
    with tempfile.TemporaryDirectory() as td:
        archive=Path(td)/asset
        urllib.request.urlretrieve(url, archive)
        with tarfile.open(archive) as tf:
            member=next((m for m in tf.getmembers()
                         if Path(m.name).name==name and m.isfile()),None)
            if member is None:
                print(f"{name}: binary not in archive"); return 1
            src=tf.extractfile(member)
            (dest_dir/name).write_bytes(src.read())
    (dest_dir/name).chmod(0o755)
    print(f"{name} installed to {dest_dir/name}")
    return 0

def run_setup(args) -> int:
    # SETUP_PARTIAL_SARIF: binaries/pip first, Chromium last; a failure
    # in one step never blocks the rest. Exit nonzero at end if any failed.
    import subprocess
    pkgs=["semgrep"]+(["bandit","checkov"] if _EDITION=="enterprise" else [])
    def _pip():
        print(f"pip installing: {' '.join(pkgs)}")
        return subprocess.run([sys.executable,"-m","pip","install",*pkgs]).returncode
    def _trivy():
        return _install_binary_tool("trivy","0.77.0",{
            ("linux","x86_64"):"trivy_0.77.0_Linux-64bit.tar.gz",
            ("linux","aarch64"):"trivy_0.77.0_Linux-ARM64.tar.gz",
            ("darwin","x86_64"):"trivy_0.77.0_macOS-64bit.tar.gz",
            ("darwin","arm64"):"trivy_0.77.0_macOS-ARM64.tar.gz",
        },"aquasecurity/trivy")
    def _gitleaks():
        return _install_binary_tool("gitleaks","8.30.1",{
            ("linux","x86_64"):"gitleaks_8.30.1_linux_x64.tar.gz",
            ("linux","aarch64"):"gitleaks_8.30.1_linux_arm64.tar.gz",
            ("darwin","x86_64"):"gitleaks_8.30.1_darwin_x64.tar.gz",
            ("darwin","arm64"):"gitleaks_8.30.1_darwin_arm64.tar.gz",
        },"gitleaks/gitleaks")
    def _chromium():
        print("installing Playwright Chromium (DAST browser)...")
        return subprocess.run([sys.executable,"-m","playwright",
                               "install","chromium"]).returncode
    failures=_run_setup_steps([("pip tools",_pip),("trivy",_trivy),
                               ("gitleaks",_gitleaks),("chromium",_chromium)])
    if failures:
        print(f"setup: INCOMPLETE — failed: {', '.join(failures)}. "
              "Other tools were still installed; fix the failure and "
              "re-run `fusen setup`, then `fusen doctor`.")
        return EXIT_THRESHOLD
    print("setup: complete — run `fusen doctor`")
    return EXIT_OK

def run_init(args) -> int:
    out = Path(args.output or "fusen.yaml")
    if out.exists():
        console.print(f"[yellow]{out} already exists; not overwriting.[/yellow]")
        return EXIT_USAGE
    out.write_text("# Fusen configuration\nsast:\n  profile: normal\ndast:\n  profile: normal\nfail_on: high\n", encoding="utf-8")
    console.print(f"[green]Wrote {out}[/green]")
    return EXIT_OK


def run_update_data(args) -> int:
    try:
        from cloud.worker.data_refresh import refresh_all
    except ModuleNotFoundError:
        console.print("[red]cloud package not installed; reinstall fusen "
                      "(pip install -e .) from the repo.[/red]")
        return EXIT_USAGE
    result = asyncio.run(refresh_all())
    print(result)
    return EXIT_OK if result.get("ok", True) else EXIT_THRESHOLD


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
    _base=_report_base(getattr(args,'output',None),'sast_report')  # NO_OLLAMA_REPORT_OUTPUT
    _base.parent.mkdir(parents=True,exist_ok=True)
    summary = orchestrator.run(
        target=args.target,
        output_pdf=str(_base.with_suffix('.pdf')),
        **_sast_format_flags(getattr(args, "format", None)),  # SETUP_PARTIAL_SARIF exact formats
        write_baseline_path=getattr(args, "write_baseline", None),
    )

    if getattr(args, "sbom", False):
        from shared.sbom import components_from_findings, write_sbom
        _comps = list(getattr(summary, "sbom_components", []) or [])
        _out = Path(str(_base)+'.cdx.json')  # NO_OLLAMA_REPORT_OUTPUT
        write_sbom(_out, _comps or components_from_findings(summary.findings),
                   summary.findings, name=args.repo_name or summary.target,
                   full_inventory=bool(_comps))
        console.print(f"[bold]SBOM:[/bold] {_out} ({len(_comps)} components)")
    lines = [
        f"[bold]Target:[/bold] {summary.target}",
        f"[bold]Findings:[/bold] {len(orchestrator._findings_for_machine_export(summary)) if hasattr(orchestrator, '_findings_for_machine_export') else summary.total_findings}",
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
    lines.append('[bold]Reports:[/bold] '+', '.join(str(p) for p in _report_paths(_base,set(getattr(args,'format',None) or {'pdf'}))))  # NO_OLLAMA_REPORT_OUTPUT
    console.print(Panel.fit(
        chr(10).join(lines),
        title="SAST Complete",
        border_style="cyan",
    ))
    _inc=_incomplete_warnings(getattr(summary,"warnings",[]))  # SAST_OUTPUT_EXIT_NOPROXY
    for _w in getattr(summary,'warnings',[]) or []:
        if _w not in _inc: console.print(f'[yellow]Warning:[/yellow] {_w}')
    for _w in _inc: console.print(f"[bold yellow]Incomplete scan:[/bold yellow] {_w}")
    if _inc and not summary.threshold_hit:
        console.print("[bold yellow]Scan incomplete (missing/failed tool); exiting nonzero. Run `fusen setup` then `fusen doctor`.[/bold yellow]")
        return EXIT_THRESHOLD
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

    formats: Set[str] = set(getattr(args,'format',None) or args.report_format or {'pdf'})  # NO_OLLAMA_REPORT_OUTPUT
    _base=_report_base(getattr(args,'output',None),'dast_report'); _base.parent.mkdir(parents=True,exist_ok=True)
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
            output_pdf=str(_base.with_suffix('.pdf')),
            write_html='html' in formats,
            write_json='json' in formats,
            write_pdf='pdf' in formats,
            write_sarif='sarif' in formats,  # SAST_OUTPUT_EXIT_NOPROXY_V4
        )
        if 'sbom' in formats:
            from shared.sbom import components_from_findings as _cf, write_sbom as _wb; _wb(Path(str(_base)+'.cdx.json'),_cf(summary.findings),summary.findings,name=summary.target)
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
        '[bold]Reports:[/bold] '+', '.join(str(p) for p in _report_paths(_base,formats)),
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


# combined-report-style-v2: same cover/colors/styles as SAST+DAST PDFs
def _combined_payload(combined, sast_summary, dast_summary):
    """Dict for the single combined report (JSON/HTML/PDF share it)."""
    def _findings(summary):
        return [f.to_dict() for f in (summary.findings if summary else [])]
    payload = combined.to_dict()
    payload["report_type"] = "combined"
    payload["sast_findings"] = _findings(sast_summary)
    payload["dast_findings"] = _findings(dast_summary)
    payload["counts"] = {
        "sast": len(payload["sast_findings"]),
        "dast": len(payload["dast_findings"]),
        "combined": combined.total_findings,
        "correlations": len(combined.correlations or []),
    }
    by_corr = {}
    for f in combined.findings:
        if getattr(f, "correlation_id", None):
            by_corr.setdefault(f.correlation_id, []).append(f)
    for corr in payload.get("correlations") or []:
        proof = []
        for f in by_corr.get(corr.get("id"), []):
            proof.append({
                "source": f.source, "rule_id": f.rule_id,
                "severity": f.severity, "file_path": f.file_path,
                "start_line": f.start_line, "url": f.url,
                "field_name": f.field_name, "payload": f.payload,
                "evidence": f.evidence,
                "exploitation_steps": f.exploitation_steps,
            })
        corr["proof"] = proof
    return payload


def _combined_pdf(path, payload, combined, sast_summary, dast_summary):
    """Combined PDF reusing the SAST/DAST report design system.

    Cover, ColoredHeader, KpiBox, severity palette/badges, chart,
    header band and footer all come from sast.reporting.pdf_report
    (identical constants in dast.reporting.pdf_report); detailed
    findings are rendered by each edition generator's own
    _render_finding/_render so formatting matches the standalone
    SAST and DAST reports exactly.
    """
    import html as _html
    from collections import Counter

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        CondPageBreak, HRFlowable, PageBreak, Paragraph, SimpleDocTemplate,
        Spacer, Table, TableStyle,
    )
    from sast.reporting.pdf_report import (
        ACCENT, BOTTOM, CW, GRAY_BG, GRAY_LINE, MARGIN, NAVY,
        SEV_COLORS, SEV_TEXT, TOP, ColoredHeader, CoverPage, KpiBox,
        NumberedCanvas, SastReportGenerator, _display_sev, _styles,
    )
    from shared.reporting.charts import SeverityBarChart

    esc = _html.escape
    s = _styles()
    counts = payload["counts"]
    target = str(payload.get("target") or "")
    title = "Combined SAST + DAST Security Report"

    doc = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=TOP, bottomMargin=BOTTOM, title=title, author="Fusen",
    )
    story = []

    # --- Cover (same CoverPage flowable as SAST report) ---
    cover_counts = {
        "total": counts["combined"],
        "raw": counts["sast"] + counts["dast"],
        "filtered": 0,
        "true_positive": combined.verdict_counts.get(
            "TRUE_POSITIVE", 0),
        "false_positive": combined.verdict_counts.get(
            "FALSE_POSITIVE", 0),
        "uncertain": combined.verdict_counts.get("UNCERTAIN", 0),
    }
    story.append(CoverPage(
        combined, target[:60], cover_counts,
        title_lines=["Combined SAST + DAST", "Security Report"],
        subtitle="Source code and live application analysis, "
                 "correlated with proof",
    ))
    story.append(PageBreak())

    # --- Table of contents (same style as SAST/DAST) ---
    story.append(ColoredHeader("Table of Contents"))
    story.append(Spacer(1, 20))
    for entry in ("1. Executive Summary",
                  "2. Correlations (code flaw -> exploiting request)",
                  "3. SAST Detailed Findings",
                  "4. DAST Detailed Findings"):
        story.append(Paragraph(entry, s["TOCEntry"]))
        story.append(HRFlowable(
            width="100%", thickness=0.4, color=GRAY_LINE,
            spaceBefore=2, spaceAfter=8))
    story.append(PageBreak())

    # --- 1. Executive summary: KPI tiles + severity chart ---
    story.append(ColoredHeader("1. Executive Summary"))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        f"A combined static (SAST + SCA + secrets) and dynamic "
        f"(DAST) assessment was performed against "
        f"<b>{esc(target)}</b> on "
        f"{esc(str(payload.get('scan_date') or ''))}. "
        f"SAST produced {counts['sast']} finding(s) and DAST "
        f"{counts['dast']} finding(s); correlation merged them into "
        f"{counts['combined']} combined finding(s) with "
        f"{counts['correlations']} correlated pair(s) linking a "
        f"code flaw to the request that exploits it.", s["Body"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Key metrics", s["H2"]))
    story.append(Spacer(1, 4))
    tile_w = 40 * mm
    tiles = [
        ("SAST findings", counts["sast"], NAVY),
        ("DAST findings", counts["dast"], ACCENT),
        ("Correlations", counts["correlations"],
         SEV_COLORS["HIGH"]),
        ("Combined", counts["combined"], SEV_COLORS["MEDIUM"]),
    ]
    row = Table([[KpiBox(l, v, c, tile_w) for l, v, c in tiles]],
                colWidths=[tile_w] * 4)
    row.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(row)
    story.append(Spacer(1, 14))
    story.append(Paragraph("Severity distribution", s["H2"]))
    sev_counts = Counter(
        (f.get("severity") or "UNKNOWN").upper()
        for f in payload["sast_findings"] + payload["dast_findings"])
    story.append(Spacer(1, 4))
    story.append(SeverityBarChart(
        dict(sev_counts), width=CW - 20, bar_height=14, gap=6))
    story.append(Spacer(1, 6))
    table_data = [["Severity", "Count"]]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        table_data.append(
            [_display_sev(sev), str(sev_counts.get(sev, 0))])
    tbl = Table(table_data, colWidths=[80, 60])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.3, GRAY_LINE),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
    ]))
    story.append(tbl)
    story.append(PageBreak())

    # --- 2. Correlations with proof (severity badge headers) ---
    story.append(ColoredHeader(
        "2. Correlations (code flaw -> exploiting request)"))
    story.append(Spacer(1, 8))
    correlations = payload.get("correlations") or []
    if not correlations:
        story.append(Paragraph(
            "No correlations were identified in this scan. "
            "SAST and DAST findings are listed separately below.",
            s["Body"]))
    for i, corr in enumerate(correlations, 1):
        if i > 1:
            story.append(CondPageBreak(260))
        sev = str(corr.get("combined_severity")
                  or "UNKNOWN").upper()
        sev_color = SEV_COLORS.get(sev, SEV_COLORS["UNKNOWN"])
        sev_text = SEV_TEXT.get(sev, colors.white)
        story.append(HRFlowable(
            width="100%", thickness=3, color=sev_color,
            spaceBefore=0, spaceAfter=8))
        header = Table(
            [[Paragraph(
                f"<b>CORR #{i}</b> <font size='8' color='#cbd5e1'>"
                f"{esc(str(corr.get('combined_title') or ''))}</font>",
                ParagraphStyle(
                    f"ch{i}", fontName="Helvetica-Bold", fontSize=11,
                    textColor=colors.white)),
              Paragraph(
                  f"<b>{_display_sev(sev).upper()}</b>",
                  ParagraphStyle(
                      f"cs{i}", fontName="Helvetica-Bold",
                      fontSize=10, textColor=sev_text, alignment=2))]],
            colWidths=[CW - 90, 90])
        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), NAVY),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(header)
        story.append(Spacer(1, 8))
        if corr.get("combined_description"):
            story.append(Paragraph(
                esc(str(corr["combined_description"]))[:2000],
                s["Body"]))
        for p in corr.get("proof") or []:
            loc = p.get("file_path") or p.get("url") or ""
            if p.get("start_line"):
                loc = f"{loc}:{p['start_line']}"
            story.append(Paragraph(
                f"<b>{esc(str(p.get('source') or ''))} proof:</b> "
                f"{esc(str(p.get('rule_id') or ''))} at "
                f"{esc(str(loc))}", s["Small"]))
            if p.get("payload"):
                story.append(Paragraph(
                    f"<b>Payload:</b> "
                    f"{esc(str(p['payload']))[:500]}", s["Small"]))
            if p.get("evidence"):
                story.append(Paragraph(
                    esc(str(p["evidence"]))[:1000], s["Code"]))
        story.append(Spacer(1, 10))

    # --- 3. SAST detailed findings (SAST generator rendering) ---
    story.append(PageBreak())
    story.append(ColoredHeader("3. SAST Detailed Findings"))
    story.append(Spacer(1, 8))
    if sast_summary is not None and sast_summary.findings:
        gen = SastReportGenerator(
            sast_summary, include_false_positives=True)
        for i, f in enumerate(gen._sorted_findings(), 1):
            if i > 1:
                story.append(CondPageBreak(300))
            story.extend(gen._render_finding(i, f))
    else:
        story.append(Paragraph(
            "No SAST findings to report.", s["Body"]))

    # --- 4. DAST detailed findings (DAST generator rendering) ---
    story.append(PageBreak())
    story.append(ColoredHeader("4. DAST Detailed Findings"))
    story.append(Spacer(1, 8))
    if dast_summary is not None and dast_summary.findings:
        from dast.reporting.pdf_report import DastReportGenerator
        gen = DastReportGenerator(dast_summary)
        for i, f in enumerate(gen._sorted_findings(), 1):
            if i > 1:
                story.append(CondPageBreak(300))
            story.extend(gen._render(i, f))
    else:
        story.append(Paragraph(
            "No DAST findings to report.", s["Body"]))

    doc.build(story, canvasmaker=lambda *a, **kw: NumberedCanvas(
        *a, target=target[:60], title=title, **kw))
    return path


def _combined_html(payload):
    """Combined HTML in the DAST HTML report's dark styling."""
    import html as _html
    esc = _html.escape
    counts = payload["counts"]
    parts = [
        "<!DOCTYPE html><html><head><meta charset=\"UTF-8\">",
        "<title>Combined SAST + DAST Security Report</title>",
        "<style>",
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',"
        "sans-serif;background:#0a0e17;color:#e0e7f0;padding:40px 20px;"
        "line-height:1.6}",
        ".container{max-width:1300px;margin:0 auto;background:#111827;"
        "border-radius:16px;padding:40px;border:1px solid #1e293b}",
        "h1{font-size:2.2em;background:linear-gradient(135deg,#60a5fa,"
        "#a78bfa);-webkit-background-clip:text;"
        "-webkit-text-fill-color:transparent}",
        "h2{color:#60a5fa;font-size:1.6em;margin:30px 0 15px;"
        "border-bottom:2px solid #1e293b;padding-bottom:10px}",
        ".badge{display:inline-block;padding:2px 12px;"
        "border-radius:20px;font-size:0.7em;font-weight:600;"
        "text-transform:uppercase}",
        ".Critical{background:#ef4444;color:white}",
        ".High{background:#f59e0b;color:black}",
        ".Medium{background:#eab308;color:black}",
        ".Low{background:#22c55e;color:black}",
        ".Info{background:#3b82f6;color:white}",
        ".card{background:#1e293b;border-radius:12px;padding:20px;"
        "margin:20px 0;border-left:4px solid #60a5fa}",
        "</style></head><body><div class=\"container\">",
        "<h1>Combined SAST + DAST Security Report</h1>",
        f"<p><b>Target:</b> {esc(str(payload.get('target') or ''))} | "
        f"<b>Date:</b> {esc(str(payload.get('scan_date') or ''))}</p>",
        f"<p>SAST findings: {counts['sast']} | DAST findings: "
        f"{counts['dast']} | Correlations: {counts['correlations']} "
        f"| Combined: {counts['combined']}</p>",
        "<h2>Correlations (code flaw &rarr; exploiting request)</h2>",
    ]
    correlations = payload.get("correlations") or []
    if not correlations:
        parts.append("<p>No correlations were identified.</p>")
    for corr in correlations:
        sev = str(corr.get("combined_severity") or "Info")
        parts.append(
            f"<div class='card'><h3>"
            f"{esc(str(corr.get('combined_title') or ''))} "
            f"<span class='badge {esc(sev.capitalize())}'>"
            f"{esc(sev)}</span></h3>"
            f"<p>{esc(str(corr.get('combined_description') or ''))}</p>")
        for p in corr.get("proof") or []:
            loc = p.get("file_path") or p.get("url") or ""
            if p.get("start_line"):
                loc = f"{loc}:{p['start_line']}"
            parts.append(
                f"<p style='color:#94a3b8;font-size:0.85em;'>"
                f"<b>{esc(str(p.get('source') or ''))} proof:</b> "
                f"{esc(str(p.get('rule_id') or ''))} at "
                f"{esc(str(loc))}</p>")
            if p.get("payload"):
                parts.append(
                    f"<p style='color:#a78bfa;font-family:monospace;'>"
                    f"Payload: {esc(str(p['payload']))}</p>")
            if p.get("evidence"):
                parts.append(
                    f"<div style='background:#0f172a;padding:10px;"
                    f"border-radius:6px;'>"
                    f"{esc(str(p['evidence'])[:1000])}</div>")
        parts.append("</div>")
    for heading, key in (("SAST Findings", "sast_findings"),
                         ("DAST Findings", "dast_findings")):
        parts.append(f"<h2>{heading}</h2>")
        if not payload[key]:
            parts.append("<p>No findings.</p>")
        for f in payload[key]:
            sev = str(f.get("severity") or "Info")
            loc = f.get("file_path") or f.get("url") or ""
            if f.get("start_line"):
                loc = f"{loc}:{f['start_line']}"
            parts.append(
                f"<div class='card'><h3>{esc(str(f.get('rule_id') or ''))} "
                f"<span class='badge {esc(sev.capitalize())}'>"
                f"{esc(sev)}</span></h3>"
                f"<p>{esc(str(f.get('description') or '')[:1000])}</p>"
                f"<p style='color:#60a5fa;word-break:break-all;'>"
                f"{esc(str(loc))}</p></div>")
    parts.append("</div></body></html>")
    return "".join(parts)


def _write_combined_reports(args, combined, sast_summary, dast_summary):
    """Write ONE combined report per requested format. Returns paths."""
    import json as _json

    formats = set(getattr(args, "format", None) or set())
    if not formats:
        formats = set(getattr(args, "report_format", None) or {"pdf"})
        if getattr(args, "sarif", False):
            formats.add("sarif")
    formats &= {"pdf", "json", "sarif", "html"}
    if not formats:
        formats = {"pdf"}

    base = _report_base(getattr(args,'output',None),'combined_report')  # NO_OLLAMA_REPORT_OUTPUT
    base.parent.mkdir(parents=True, exist_ok=True)
    payload = _combined_payload(combined, sast_summary, dast_summary)
    written = []

    if "json" in formats:
        path = base.with_suffix(".json")
        path.write_text(_json.dumps(payload, indent=2,
                                     ensure_ascii=False),
                        encoding="utf-8")
        written.append(path)
    if "sarif" in formats:
        path = base.with_suffix(".sarif")
        from sast.reporting.sarif_report import write_sarif
        write_sarif(combined, str(path))
        written.append(path)
    if "html" in formats:
        path = base.with_suffix(".html")
        path.write_text(_combined_html(payload), encoding="utf-8")
        written.append(path)
    if "pdf" in formats:
        path = base.with_suffix(".pdf")
        _combined_pdf(path, payload, combined, sast_summary,
                      dast_summary)
        written.append(path)
    return written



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
        write_pdf=False,  # single combined report only
        write_json=False,
        write_sarif=bool(getattr(args, "sarif", False)),
        write_baseline_path=getattr(args, "write_baseline", None),
    )

    console.print("[bold]Phase 2: DAST[/bold]")
    dast_target = args.dast_url or args.target
    if not dast_target.startswith(("http://", "https://")):
        console.print(
            "[yellow]Target is not a URL and --dast-url not set; "
            "skipping DAST in 'combine' mode.[/yellow]"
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
            write_html=False,
            write_json=False,
            write_pdf=False,
        )

    console.print("[bold]Phase 3: Correlation[/bold]")
    correlator = Correlator(llm_client=dast_client or sast_client)
    combined = correlator.correlate(sast_summary, dast_summary)

    report_paths = _write_combined_reports(
        args, combined, sast_summary, dast_summary)
    out = report_paths[0] if report_paths else Path(
        "./reports/combined_report")

    console.print(Panel.fit(
        f"[bold]SAST findings:[/bold] {len(sast_summary.findings)}\n"
        f"[bold]DAST findings:[/bold] "
        f"{len(dast_summary.findings) if dast_summary else 0}\n"
        f"[bold]Combined:[/bold] {combined.total_findings}\n"
        f"[bold]Output:[/bold] "
        + ", ".join(str(p) for p in report_paths),
        title="Combine Complete",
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
        _img_runner = ImageRunner(
            scan_timeout=int(getattr(sast_cfg, "sca_scan_timeout", 1800)),
        )
        findings = _img_runner.run(image_target)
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
    summary.sbom_components = list(getattr(_img_runner, 'last_components', []) or [])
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
    if getattr(args, "sbom", False):
        from shared.sbom import components_from_findings, write_sbom
        _comps = list(getattr(summary, "sbom_components", []) or [])
        _out = Path(pdf_path).with_name(Path(pdf_path).stem + ".cdx.json")
        write_sbom(_out, _comps or components_from_findings(summary.findings),
                   summary.findings, name=image_target, full_inventory=bool(_comps))
        console.print(f"[bold]SBOM:[/bold] {_out} ({len(_comps)} components)")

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
        if args.mode == "sast" and getattr(args, "scan_type", "all") in ("sca", "secrets"):
            scan_type = args.scan_type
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
                    "image_ref": args.target,
                    "repo_name": args.repo_name,
                    **extra,
                },
            )
        elif args.mode != "combine":
            console.print(
                f"[red]Mode '{args.mode}' is not supported with "
                "--server/--api-key.[/red]"
            )
            return EXIT_USAGE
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
      if (el.type === "password") return;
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

    steps: list[dict] = []

    def record(step: dict) -> None:
        clean = {k: v for k, v in step.items() if v not in (None, "")}
        selector = clean.get("selector", "")
        if selector:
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
            browser.close()
    except Exception as exc:
        console.print(f"[red]Recorder failed:[/red] {exc}")
        return EXIT_THRESHOLD

    out = Path(args.output or "fusen-recorded-auth.yaml")
    auth = {
        "auth": {
            "type": "form",
            "login": {
                "url": args.target,
                "steps": steps,
            },
        },
    }
    out.write_text("# Fusen configuration\nsast:\n  profile: normal\ndast:\n  profile: normal\nfail_on: high\n", encoding="utf-8")
    try:
        out.chmod(0o600)
    except OSError:
        pass
    console.print(
        f"[green]Saved auth config:[/green] {out} (chmod 600)\n"
        "[green]Steps JSON to paste into GUI → Recorded steps:[/green]\n"
        f"{json.dumps(steps, indent=2)}\n"
        "[yellow]Review the steps, add password values via ${env:VAR} if needed, "
        "and do not commit the file.[/yellow]"
    )
    return EXIT_OK


def _main_impl() -> int:
    parser = build_parser()
    args = parser.parse_args()
    setup_logging(args.verbose)
    _verify_edition()
    if args.mode == "record-login":
        return record_login(args)
    if args.mode == "doctor":
        return run_doctor(args)
    if args.mode == "setup":
        return run_setup(args)
    if args.mode == "init":
        return run_init(args)
    if args.mode == "update-data":
        return run_update_data(args)
    if args.mode == "iac" and _EDITION == "community":
        console.print("[yellow]IaC scanning is an Enterprise feature. "
                      "See https://fusensec.dev[/yellow]")
        return EXIT_USAGE
    if args.mode == "sca":
        args.no_sast = True
        args.no_secrets = True
    if args.mode == "secrets":
        args.no_sast = True
        args.no_sca = True

    if args.server and args.mode in ("dast-bulk", "iac"):
        console.print(
            "[red]'fusen "
            + ("dast bulk" if args.mode == "dast-bulk" else args.mode)
            + "' is local-only and does not support "
            "--server/--api-key. Run it without --server, or submit "
            "targets one by one with 'fusen dast <url> --server ...'.[/red]"
        )
        return EXIT_USAGE
    if args.mode in ("sast", "sca", "secrets", "combine", "iac") \
            and args.target and not Path(args.target).exists():
        console.print(f"[red]Target not found:[/red] {args.target}")
        return EXIT_USAGE
    if args.mode == "dast-bulk" and not Path(args.targets_file).exists():
        console.print(
            f"[red]Targets file not found:[/red] {args.targets_file}"
        )
        return EXIT_USAGE
    args.repo_name = (args.repo_name or "").strip()
    if args.mode in ("sast", "sca", "secrets", "combine") and not args.repo_name:
        args.repo_name = pathlib.Path(args.target).resolve().name or "scan"
    if not args.repo_name:
        args.repo_name = _derive_repo_name(args)
        console.print(
            f"[dim]Using derived repository name: {args.repo_name}[/dim]"
        )
    if bool(args.server) != bool(args.api_key) and args.mode not in ("doctor", "setup", "init", "update-data", "record-login"):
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

    if args.auth_config and args.targets_file:
        console.print(
            "[red]--auth-config is not supported with "
            "--targets-file.[/red]"
        )
        return EXIT_USAGE
    if args.auth_config and args.mode not in ("dast", "all"):
        console.print(
            "[red]--auth-config is only valid in 'dast'/'all' mode."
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
    if args.sarif and args.mode in ("dast", "dast-bulk"):
        console.print(
            "[red]--format sarif is only valid in 'sast' or 'all' "
            "modes.[/red]"
        )
        return EXIT_USAGE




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
        return run_iac_cli(args, sast_cfg)
    if args.mode == "image":
        return run_image(args, sast_cfg)
    if args.mode in ("sast", "sca", "secrets"):
        return run_sast(args, sast_cfg, sast_client)
    if args.mode == "dast-bulk":
        return asyncio.run(run_dast_bulk(args, dast_cfg, dast_client))
    if args.mode == "dast":
        return asyncio.run(run_dast(
            args, dast_cfg, dast_client, auth_cfg=auth_cfg,
        ))
    return asyncio.run(run_all(
        args, sast_cfg, dast_cfg, sast_client, dast_client,
    ))



def main() -> int:
    try:
        return _main_impl()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())