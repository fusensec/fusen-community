"""Attack taxonomy: decide which DAST checks run in a given profile.

Every check, blind class and pipeline stage has an ``AttackSpec`` with:

* a ``category`` (GENERAL / STACK_GATED / OPT_IN) — the existing decision
  logic based on tech stack and ``enable_*`` flags;
* a ``min_profile`` (quick / normal / comprehensive) — the new tier gate.

``AttackTaxonomy.should_run(name, tech_stack, config)`` returns
``(run, reason)`` so the scanner can log exactly why a check was skipped.
Check names are the ``BaseCheck.name`` values (e.g. ``"header"``,
``"request-smuggling"``), which lets the scanner pass each instance's
``name`` directly.

This module was previously dead code: it was never imported by the
scanner. It is now wired into ``DastScanner`` and actually filters the
check tuples.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from .tech_stack import TechStack

logger = logging.getLogger(__name__)

# Higher number = heavier / slower / noisier profile.
# Community ships quick and normal only; deeper tiers belong to Enterprise.
PROFILE_RANK = {"quick": 1, "normal": 2, "comprehensive": 3}


class AttackCategory(str, Enum):
    GENERAL = "general"
    STACK_GATED = "stack_gated"
    OPT_IN = "opt_in"


@dataclass(frozen=True)
class AttackSpec:
    name: str
    category: AttackCategory
    predicate: Optional[Callable[[TechStack, object], bool]] = None
    description: str = ""
    min_profile: str = "quick"


# ====================================================================
# Stack predicates (unchanged logic from the original taxonomy)
# ====================================================================
def _log4shell_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    return any(ts.languages.get(lang, 0) >= 70 for lang in ("java",)) or any(
        ts.frameworks.get(fw, 0) >= 70
        for fw in ("spring", "struts", "jsf", "grails")
    )


def _deser_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    return any(
        ts.languages.get(lang, 0) >= 60
        for lang in ("java", "csharp", "php", "python")
    )


def _prototype_pollution_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    return any(
        ts.languages.get(lang, 0) >= 60
        for lang in ("node", "javascript", "typescript")
    )


def _mass_assignment_predicate(ts: TechStack, cfg) -> bool:
    # Mass assignment needs a JSON API, which any server-side stack can
    # expose. The check itself gates on `application/json` at runtime,
    # so running it on more stacks is cheap and avoids false negatives
    # on PHP/Go/.NET APIs that have no fingerprinted framework.
    if not ts.has_any_signal():
        return True
    json_frameworks = (
        "rails", "django", "spring", "laravel",
        "express", "nextjs", "aspnet",
    )
    if any(ts.frameworks.get(fw, 0) >= 50 for fw in json_frameworks):
        return True
    server_langs = (
        "php", "python", "ruby", "java", "csharp", "golang", "go",
        "node", "javascript", "typescript",
    )
    return any(ts.languages.get(lang, 0) >= 50 for lang in server_langs)


def _blind_xxe_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    non_xxe_langs = ("node", "golang", "go", "rust")
    detected = {k for k, v in ts.languages.items() if v >= 60}
    if not detected:
        return True
    return not detected.issubset(non_xxe_langs)


def _blind_rce_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    server_langs = ("php", "python", "ruby", "java", "csharp", "golang", "go")
    return any(ts.languages.get(lang, 0) >= 60 for lang in server_langs)


def _blind_ssrf_predicate(ts: TechStack, cfg) -> bool:
    if not ts.has_any_signal():
        return True
    return any(
        ts.languages.get(lang, 0) >= 60
        for lang in ("php", "python", "ruby", "java", "csharp",
                     "golang", "go", "node", "rust")
    )


def _enable_flag(name: str) -> Callable[[TechStack, object], bool]:
    """Build a predicate that reads config.<enable_flag>."""
    flag = f"enable_{name}"

    def predicate(ts: TechStack, cfg) -> bool:
        return bool(getattr(cfg, flag, True))

    return predicate


# ====================================================================
# Registry
# ====================================================================
SPECS: list[AttackSpec] = [
    # ---- quick: cheap, high-signal, non-destructive ------------------
    AttackSpec("header", AttackCategory.GENERAL,
               description="Missing security headers"),
    AttackSpec("cookie", AttackCategory.GENERAL,
               predicate=_enable_flag("cookie_check")),
    AttackSpec("csrf", AttackCategory.GENERAL,
               predicate=_enable_flag("csrf_check")),
    AttackSpec("cleartext", AttackCategory.GENERAL,
               predicate=_enable_flag("cleartext_check")),
    AttackSpec("dir-listing", AttackCategory.GENERAL,
               predicate=_enable_flag("dir_listing")),
    AttackSpec("info-disclosure", AttackCategory.GENERAL,
               predicate=_enable_flag("info_disclosure")),
    AttackSpec("open-redirect", AttackCategory.GENERAL,
               predicate=_enable_flag("open_redirect")),
    AttackSpec("login-sqli", AttackCategory.GENERAL,
               predicate=_enable_flag("login_sqli")),
    AttackSpec("cors", AttackCategory.GENERAL),
    AttackSpec("response-data", AttackCategory.GENERAL,
               description="Secrets in response bodies"),
    AttackSpec("host-header", AttackCategory.GENERAL),
    AttackSpec("clickjacking", AttackCategory.GENERAL,
               description="Confirmed frameability"),
    AttackSpec("path-bypass", AttackCategory.GENERAL,
               description="Normalization auth bypass"),
    AttackSpec("default-pages", AttackCategory.GENERAL,
               description="Default/admin page discovery (target-scoped)"),
    AttackSpec("injector-stage", AttackCategory.GENERAL,
               description="Per-field payload injection; payload count is "
                           "controlled by max_payloads_per_input"),

    # ---- normal: moderate cost, request-generating -------------------
    AttackSpec("backup-files", AttackCategory.GENERAL, min_profile="normal",
               predicate=_enable_flag("backup_files")),
    AttackSpec("graphql", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("jwt", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("csv-injection", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("deserialization", AttackCategory.STACK_GATED,
               min_profile="normal", predicate=_deser_predicate),
    AttackSpec("mass-assignment", AttackCategory.STACK_GATED,
               min_profile="normal", predicate=_mass_assignment_predicate),
    AttackSpec("prototype-pollution", AttackCategory.STACK_GATED,
               min_profile="normal",
               predicate=_prototype_pollution_predicate),
    AttackSpec("log4shell", AttackCategory.STACK_GATED,
               min_profile="normal", predicate=_log4shell_predicate),
    AttackSpec("password-reset-poisoning", AttackCategory.GENERAL,
               min_profile="normal"),
    AttackSpec("idor", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("cache-poisoning", AttackCategory.GENERAL,
               min_profile="normal"),
    AttackSpec("api-version-downgrade", AttackCategory.GENERAL,
               min_profile="normal"),
    AttackSpec("xhr-scan", AttackCategory.GENERAL, min_profile="normal",
               description="Replay of captured XHR/fetch requests"),
    AttackSpec("api-scan", AttackCategory.GENERAL, min_profile="normal",
               description="OpenAPI / GraphQL walkers"),
    AttackSpec("client-library-check", AttackCategory.GENERAL,
               min_profile="normal",
               description="Client-side library SCA"),

    # ---- comprehensive: slow, noisy or state-changing ---------------
    AttackSpec("request-smuggling", AttackCategory.GENERAL,
               min_profile="comprehensive",
               description="Raw-socket CL/TE desync timing probe"),
    AttackSpec("file-upload", AttackCategory.GENERAL,
               min_profile="comprehensive",
               description="Multipart upload probes (state-changing)"),
    AttackSpec("jwt-alg-confusion", AttackCategory.GENERAL,
               min_profile="comprehensive",
               description="RS256->HS256 forgery + weak secrets"),
    AttackSpec("oauth-misconfig", AttackCategory.GENERAL,
               min_profile="comprehensive"),
    AttackSpec("websocket-cswsh", AttackCategory.GENERAL,
               min_profile="comprehensive"),
    AttackSpec("blind-xxe", AttackCategory.STACK_GATED,
               min_profile="comprehensive", predicate=_blind_xxe_predicate),
    AttackSpec("blind-ssrf", AttackCategory.STACK_GATED,
               min_profile="comprehensive", predicate=_blind_ssrf_predicate),
    AttackSpec("blind-rce", AttackCategory.STACK_GATED,
               min_profile="comprehensive", predicate=_blind_rce_predicate),
    AttackSpec("blind-sqli", AttackCategory.GENERAL,
               min_profile="comprehensive"),
    AttackSpec("exploit-db-scan", AttackCategory.GENERAL,
               min_profile="normal",
               description="Nuclei template confirmation (cloud + API tags)"),

    # ---- DVWA full-menu coverage + high-value gaps ----------------
    AttackSpec("rate-limit", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("captcha-bypass", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("weak-session", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("session-fixation", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("dom-xss", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("stored-xss", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("csp-bypass", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec(
        "default-credentials", AttackCategory.GENERAL,
        # Cheap (max two tries per username) and documented as running
        # in every profile. Only the enable_default_credentials flag
        # gates it; the profile tier must not silently skip it.
        min_profile="quick",
        predicate=_enable_flag("default_credentials"),
        description="Opt-in default/weak credential probes on login forms "
                    "and API auth endpoints",
    ),
    AttackSpec("client-validation", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("blind-sqli-inband", AttackCategory.GENERAL, min_profile="normal"),
    AttackSpec("tls-config", AttackCategory.GENERAL, min_profile="normal",
               description="Target-scoped TLS version/cipher/cert check"),
    AttackSpec("http-methods", AttackCategory.GENERAL, min_profile="normal",
               description="Target-scoped dangerous method probe"),
    AttackSpec("race-condition", AttackCategory.GENERAL,
               min_profile="comprehensive",
               description="Concurrent repeated state change"),

    # ---- always opt-in regardless of profile -------------------------
    AttackSpec("bruteforce-params", AttackCategory.OPT_IN,
               min_profile="comprehensive",
               description="40-param brute force (very noisy)"),
]


# ====================================================================
# Taxonomy
# ====================================================================
class AttackTaxonomy:
    def __init__(
        self, specs: list[AttackSpec] | None = None,
        profile: str = "normal",
    ) -> None:
        self._specs = {s.name: s for s in (specs or SPECS)}
        self.profile = profile
        self.rank = PROFILE_RANK.get(profile, PROFILE_RANK["normal"])

    def should_run(
        self, name: str, tech_stack: TechStack, config,
    ) -> tuple[bool, str]:
        disabled = getattr(config, "profile_disabled_checks", []) or []
        if name in disabled:
            return False, "explicitly disabled by profile_disabled_checks"

        enabled = getattr(config, "profile_enabled_checks", []) or []
        promoted = name in enabled

        # Strict allow-list: a custom profile runs ONLY the checks the
        # user listed, including unregistered ones. Every other profile
        # keeps the previous tier/promotion behavior.
        spec = self._specs.get(name)
        if spec is None:
            return True, "unregistered-allowed"

        needed = PROFILE_RANK.get(spec.min_profile, PROFILE_RANK["normal"])
        if needed > self.rank and not promoted:
            return False, f"profile {self.profile} < {spec.min_profile}"

        if spec.category == AttackCategory.OPT_IN:
            if promoted:
                return True, "explicitly enabled"
            flag_name = f"enable_{name.replace('-', '_')}"
            enabled = bool(getattr(config, flag_name, False))
            if enabled:
                return True, f"opt-in enabled ({flag_name}=true)"
            return False, f"opt-in disabled ({flag_name} unset)"

        if spec.category == AttackCategory.STACK_GATED:
            if spec.predicate is None:
                return True, "stack-gated (no predicate)"
            try:
                matched = spec.predicate(tech_stack, config)
            except Exception as e:
                logger.warning(
                    "Predicate for %s raised %s; defaulting to run",
                    name, e,
                )
                return True, "stack-gated (predicate error)"
            return matched, ("stack match" if matched else "stack mismatch")

        if spec.predicate is not None:
            try:
                if not spec.predicate(tech_stack, config):
                    return False, "general (config disabled)"
            except Exception as e:
                logger.warning(
                    "GENERAL predicate for %s raised %s", name, e,
                )
        return True, "general"

    def filter_checks(
        self, checks, tech_stack: TechStack, config,
    ) -> list:
        """Return only the checks allowed by profile/stack/config."""
        kept = []
        for check in checks:
            run, reason = self.should_run(
                getattr(check, "name", ""), tech_stack, config,
            )
            if run:
                kept.append(check)
            else:
                logger.debug(
                    "Skipping check %s: %s",
                    getattr(check, "name", "?"), reason,
                )
        return kept

    def log_plan(self, tech_stack: TechStack, config) -> None:
        lines: list[str] = []
        for name, spec in sorted(self._specs.items()):
            run, reason = self.should_run(name, tech_stack, config)
            marker = "RUN " if run else "SKIP"
            lines.append(
                f"  {marker} {name:<32} "
                f"[{spec.min_profile:<13}] {reason}"
            )
        logger.info(
            "Attack taxonomy plan (profile=%s, stack=%s):\n%s",
            self.profile,
            tech_stack.summary() if tech_stack else "unknown",
            "\n".join(lines),
        )


def build_taxonomy(profile: str = "normal") -> AttackTaxonomy:
    return AttackTaxonomy(SPECS, profile=profile)
