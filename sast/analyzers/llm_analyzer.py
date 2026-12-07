"""LLM triage for SAST, SCA, and SECRET findings.

Every SAST/SCA/SECRET finding is sent to the LLM. False-positive
reduction combines model-driven judgement with three cheap
pre-checks that run before the main call.

FP-reduction mechanisms
-----------------------
Five mechanisms convert ambiguous or unknown findings into
confident FALSE_POSITIVE or TRUE_POSITIVE verdicts:

  1. ``_precheck_sanitized`` — a cheap single-question prompt that
     asks the model "is a sanitizer on the sink path?" Only runs
     for the six high-FP classes (sqli, xss, rce, lfi, ldap,
     xpath). When it returns ``sanitized=true`` with a confident
     fp_probability, the full triage call is skipped entirely.

  2. ``_apply_fp_override`` — numeric fp_probability overrides a
     contradicting categorical verdict.

  3. ``_needs_retry`` — retries UNCERTAIN verdicts when the model
     was indecisive (LOW or MEDIUM confidence).

  4. ``_retry_triage`` — the ambiguity retry, uses class-specific
     sanitizer hints.

  5. ``_apply`` — populates ``confidence_score`` from
     fp_probability so downstream consumers can filter
     numerically.

Variable-mismatch guard (v8)
----------------------------
A class of LLM hallucination observed in production: the model
reads the surrounding context, spots a variable from a *nearby*
line, and describes the wrong vulnerability. Concrete example
from the vulnweb scan:

  Evidence line 218:
      echo "<p ...>Loading plugin: <code>$plugin.php</code></p>";
  LLM said: "The $target variable, which is user-controlled
            through the 'target' GET parameter, is directly
            echoed..."

  Line 218 uses `$plugin`. Line 237 (elsewhere in the file) uses
  `$target`. The LLM conflated the two findings in the same
  file.

When the LLM's prose references PHP variables that do not
appear in the evidence line, the finding is either re-analyzed
with an explicit "use this variable" hint (one retry), or
downgraded to UNCERTAIN with a manual-review note. The
evidence field is used as the anchor because it is the exact
line the scanner matched.

Scope: PHP only. Other languages have no reliable sigil to
anchor on. JS/C#/Python can be added in a later pass.

JSON parse resilience
---------------------
``_parse_json_object`` in ``shared/llm_client`` salvages field-by-
field when a single value breaks the whole object.

Context window
--------------
``extract_function_context`` is called with ``max_lines=250`` so
the model sees the sink plus a meaningful amount of the data flow
feeding it.
"""
from __future__ import annotations

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core.enums import Verdict, Confidence, FindingSource
from core.models import Finding
from shared.cache import DiskCache
from shared.llm_client import OllamaClient, PROMPT_VERSION
from shared.file_utils import (
    extract_context, extract_function_context, detect_language,
)
from shared.mitigation_sanity import sanitize_mitigation
from shared.patch_validator import validate_patch
from shared.text_utils import (
    clean_latex,
    fix_php_sigil,
    strip_section_labels,
)
from shared.verdict_policy import is_honest, llm_verdict

from .base_analyzer import BaseAnalyzer

logger = logging.getLogger(__name__)


# ====================================================================
# Secret-shaped rule hints
# ====================================================================
_SECRET_RULE_HINTS = (
    ".secrets.",
    ".secret.",
    "detected-aws",
    "detected-gcp",
    "detected-azure",
    "detected-jwt",
    "detected-slack",
    "detected-stripe",
    "detected-twilio",
    "detected-sendgrid",
    "detected-private-key",
    "detected-generic-api-key",
    "detected-hardcoded",
    "detected-npm",
    "detected-openai",
)


# ====================================================================
# Key-name aliases
# ====================================================================
_DESC_KEYS = (
    "specific_description", "description", "specific", "summary",
)
_IMPACT_KEYS = (
    "impact", "business_impact", "consequences", "risk",
)
_MITIGATION_KEYS = (
    "mitigation", "remediation", "fix", "recommendation", "solution",
)
_REASONING_KEYS = (
    "reasoning", "rationale", "justification", "explanation",
)
_PATCH_KEYS = (
    "code_patch", "patch", "code_fix", "suggested_patch",
)
_PATCH_KEY_SET = frozenset(_PATCH_KEYS)


# ====================================================================
# FP-reduction constants
# ====================================================================
_FP_OVERRIDE_THRESHOLD = 65
_RETRY_BAND = (40, 70)
_LLM_CONTEXT_LINES = 250

_SANITIZER_PRECHECK_CLASSES = frozenset({
    "sqli", "xss", "rce", "lfi", "ldap", "xpath",
})

_TRUNCATED_SALVAGE_THRESHOLD = 5


def _sanitizer_hint_for(vuln_class: str) -> str:
    """Class-specific sanitizer cheat sheet for the retry prompt."""
    return {
        "sqli": "Look for PreparedStatement with `?` placeholders, "
                "encodeForSQL, or a parameterised cursor.execute "
                "call. A PreparedStatement built from a string that "
                "already contains concatenated user input is NOT "
                "sanitized.",
        "xss":  "Look for Encode.forHtml, HtmlUtils.htmlEscape, "
                "StringEscapeUtils.escapeHtml4, htmlspecialchars, "
                "or Jinja2 autoescape. The encoder must be applied "
                "to the exact variable reaching the response "
                "writer, not to a different one.",
        "rce":  "Look for encodeForOS, ProcessStartInfo with "
                "UseShellExecute=false, or subprocess with "
                "shell=False. An argument list is safer than a "
                "shell string.",
        "lfi":  "Look for FilenameUtils.getName, os.path.basename, "
                "os.path.realpath followed by a base-directory "
                "check, or getCanonicalPath. A bare realpath() "
                "without a prefix check is not a full defense.",
        "ldap": "Look for encodeForLDAP or "
                "LdapEncoder.filterEncode.",
        "xpath": "Look for encodeForXPath.",
    }.get(vuln_class, "")


_EVIDENCE_HINTS = {
    "sqli": "Look for: the SQL string, the variables interpolated "
            "into it, and any PreparedStatement / bindParam / "
            "cursor.execute(?, ...) call.",
    "xss":  "Look for: the variable being written to the response, "
            "and any Encode.forHtml / htmlEscape / htmlspecialchars "
            "call on its path.",
    "rce":  "Look for: the process-spawn call, the argument list, "
            "and whether shell=True / UseShellExecute=true is set.",
    "lfi":  "Look for: the file-open call, the path variable, and "
            "any realpath / getCanonicalPath / basename call.",
    "ssrf": "Look for: the HTTP client call, the URL variable, and "
            "any allowlist or host-validation check.",
    "ldap": "Look for: the LDAP search call, the filter string, and "
            "any encodeForLDAP / filterEncode call.",
    "xpath": "Look for: the XPath compile/evaluate call, the "
             "expression variable, and any encodeForXPath call.",
}


def _get_field(data: Dict[str, Any], *names: str) -> str:
    """Return the first non-empty string value among ``names``."""
    if not data:
        return ""
    for name in names:
        value = data.get(name)
        if value is None:
            continue
        if isinstance(value, str):
            if value.strip():
                return value
        elif isinstance(value, (list, tuple)):
            joined = "\n".join(
                str(v) for v in value if str(v).strip()
            )
            if joined.strip():
                return joined
        elif isinstance(value, dict):
            serialized = json.dumps(value, ensure_ascii=False)
            if serialized.strip():
                return serialized
        else:
            text = str(value)
            if text.strip():
                return text
    return ""


# ====================================================================
# Storage-time cleaning
# ====================================================================
def _clean_for_storage(text: str) -> str:
    if not text:
        return ""
    stripped = strip_section_labels(text)
    return fix_php_sigil(clean_latex(stripped))


def _clean_code_for_storage(text: str) -> str:
    if not text:
        return ""
    out = str(text)
    out = out.replace("\\`", "`")
    out = re.sub(
        r"^\s*```[a-zA-Z]*\s*$", "", out, flags=re.MULTILINE,
    )
    out = out.replace("```", "")
    return out.strip()


# ====================================================================
# Second-pass patch prompt
# ====================================================================
_PATCH_PROMPT_TEMPLATE = (
    "You previously triaged a security finding but did not provide "
    "a code patch. The finding is confirmed TRUE_POSITIVE and "
    "requires a fix.\n"
    "\n"
    "## Finding\n"
    "- Rule: {rule_id}\n"
    "- Language: {language}\n"
    "- File: {file_path}\n"
    "- Line: {line}\n"
    "- Description: {description}\n"
    "- CWE: {cwe}\n"
    "\n"
    "## Vulnerable code\n"
    "```\n"
    "{code_context}\n"
    "```\n"
    "\n"
    "## Your task\n"
    "Produce a MINIMAL, syntactically valid patch for the "
    "vulnerable line only. Do not rewrite the whole file. Do not "
    "include markdown fences. Do not use LaTeX. Do not invent "
    "function names that are not in the source or in the "
    "language's standard library.\n"
    "\n"
    "For PHP specifically:\n"
    "  - Use $_GET, $_POST, $_REQUEST (with the dollar sign).\n"
    "  - Use htmlspecialchars() for HTML output escaping.\n"
    "  - Use preg_match() (with two g's) for regex.\n"
    "  - include() arguments must end with '.php' or a variable.\n"
    "  - Superglobals must be inside double-quoted strings or\n"
    "    concatenated, never inside single-quoted strings.\n"
    "  - Array keys must be quoted: $_GET['name'], not "
    "$_GET[name].\n"
    "  - For SQL, use prepared statements with bound parameters.\n"
    "\n"
    "Respond with ONLY this JSON object. Escape inner double "
    "quotes as \\\" and backslashes as \\\\.\n"
    "{{\n"
    "  \"code_patch\": \"string\"\n"
    "}}\n"
)


# ====================================================================
# Evidence-first prompt
# ====================================================================
_EVIDENCE_PROMPT_TEMPLATE = (
    "You are reviewing a piece of code to determine whether a "
    "security finding is real. Before making any judgment, "
    "enumerate the concrete facts you can see.\n"
    "\n"
    "## Rule that fired\n"
    "{rule_id}\n"
    "\n"
    "## Code\n"
    "```\n"
    "{code_context}\n"
    "```\n"
    "\n"
    "## Your task\n"
    "List ONLY what you can prove from the code above:\n"
    "  1. Variable names that reach the suspicious sink.\n"
    "  2. Any sanitizer, encoder, or validator applied to those "
    "variables before the sink.\n"
    "  3. The sink or dangerous call itself, with its arguments.\n"
    "  4. Whether the enclosing function is reachable from a "
    "public entry point (main, route handler, CLI).\n"
    "\n"
    "Do NOT give a verdict. Do NOT suggest fixes. Answer as plain "
    "prose, no JSON, no code fences. One paragraph.\n"
)


# JSON-escape reminder appended on retry after a parse failure.
_ESCAPE_RETRY_NOTE = (
    "\n\nIMPORTANT: Your previous response was not valid JSON. "
    "Escape every inner double quote as \\\" and every backslash "
    "as \\\\. If a code snippet contains too many escapes to "
    "remain valid JSON, OMIT the code_patch field entirely. "
    "Return ONLY the JSON object, no prose."
)


class LLMAnalyzer(BaseAnalyzer):
    """Triages SAST/SCA/SECRET findings with a local Ollama model."""

    def __init__(
        self,
        client: OllamaClient,
        cache_dir: Optional[str] = None,
        context_lines: int = _LLM_CONTEXT_LINES,
        max_workers: int = 1,
        max_context_chars: int = 24000,
        evidence_first: bool = False,
    ) -> None:
        self.client = client
        self.context_lines = context_lines
        self.max_workers = max(1, max_workers)
        self.max_context_chars = max_context_chars
        self.evidence_first = evidence_first
        self.cache = DiskCache(
            cache_dir=cache_dir,
            namespace="sast",
            version=PROMPT_VERSION,
        )

    # ----------------------------------------------------------------
    @classmethod
    def _finding_type(cls, rule_id: str) -> str:
        rid = (rule_id or "").lower()
        if rid.startswith("sca:"):
            return "SCA"
        if rid.startswith("secret:"):
            return "SECRET"
        if any(h in rid for h in _SECRET_RULE_HINTS):
            return "SECRET"
        return "SAST"

    # ----------------------------------------------------------------
    @staticmethod
    def _vuln_class(finding: Finding) -> str:
        """Map a finding's CWE set to a vuln_class key."""
        cwes = {str(c).upper() for c in (finding.cwe or [])}
        if cwes & {"CWE-89", "CWE-943", "CWE-564"}:
            return "sqli"
        if cwes & {"CWE-79", "CWE-80", "CWE-83", "CWE-87"}:
            return "xss"
        if cwes & {"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-96"}:
            return "rce"
        if cwes & {"CWE-22", "CWE-23", "CWE-98", "CWE-434"}:
            return "lfi"
        if cwes & {"CWE-90"}:
            return "ldap"
        if cwes & {"CWE-643"}:
            return "xpath"
        return ""

    # ----------------------------------------------------------------
    @staticmethod
    def _apply_fp_override(
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Reconcile verdict and fp_probability when they disagree."""
        if not isinstance(data, dict):
            return data

        if is_honest():
            # The model's categorical verdict is authoritative.
            # fp_probability is diagnostic only and must never
            # overwrite a categorical answer (the old fp >= 65 override).
            data["verdict"] = llm_verdict(data)
            return data

        verdict = (data.get("verdict") or "").upper()
        try:
            fp = int(data.get("fp_probability") or 0)
        except (TypeError, ValueError):
            fp = 0

        if fp >= _FP_OVERRIDE_THRESHOLD:
            data["verdict"] = "FALSE_POSITIVE"
            if not data.get("confidence"):
                data["confidence"] = "HIGH"

        if verdict == "FALSE_POSITIVE" and fp < 60:
            data["fp_probability"] = 70

        if verdict == "TRUE_POSITIVE" and fp >= 80:
            data["verdict"] = "FALSE_POSITIVE"
            data["confidence"] = "HIGH"

        return data

    # ----------------------------------------------------------------
    @staticmethod
    def _needs_retry(data: Dict[str, Any]) -> bool:
        """True if the model was ambiguous enough to warrant a retry.

        Only UNCERTAIN verdicts are retryable. HIGH-confidence
        UNCERTAIN is genuinely confused and retrying wastes calls.
        """
        if not isinstance(data, dict):
            return False
        verdict = (data.get("verdict") or "").upper()
        conf = (data.get("confidence") or "").upper()

        if verdict != "UNCERTAIN":
            return False
        if conf == "LOW":
            return True
        if conf == "MEDIUM":
            return True
        return False

    # ----------------------------------------------------------------
    def _retry_triage(
        self, finding: Finding, context: str,
    ) -> Optional[Dict[str, Any]]:
        """One focused retry for ambiguous findings."""
        if not self.client or not self.client.available:
            return None
        vuln_class = self._vuln_class(finding)
        hint = _sanitizer_hint_for(vuln_class)
        note = (
            "\n\nNOTE: This is a RETRY. The previous triage "
            "returned UNCERTAIN, which is not useful for CI. "
            "Re-read the full context below and commit to either "
            "TRUE_POSITIVE or FALSE_POSITIVE. If a sanitizer, "
            "encoder, parameter binder, or allow-list appears on "
            "the sink path, return FALSE_POSITIVE with confidence "
            "HIGH. Otherwise return TRUE_POSITIVE with confidence "
            "HIGH or MEDIUM. Also return a numeric fp_probability "
            "(0-100)."
        )
        if hint:
            note += f"\n\nSanitizer hint for this class: {hint}"
        try:
            return self.client.enrich_sast(
                rule_id=finding.rule_id or "",
                finding_type=self._finding_type(finding.rule_id or ""),
                language=detect_language(finding.file_path or ""),
                file_path=finding.file_path or "",
                line=finding.start_line or 0,
                severity=finding.severity,
                semgrep_message=(
                    (finding.description or "") + note
                ),
                cwe=list(finding.cwe or []),
                owasp=list(finding.owasp or []),
                code_context=context,
            )
        except Exception as e:
            logger.debug("Retry triage failed: %s", e)
            return None

    # ================================================================
    # Variable-mismatch guard (v8)
    # ================================================================
    @staticmethod
    def _extract_php_vars(text: str) -> set:
        """Extract PHP-style variable references from ``text``.

        Returns a set of strings like ``{"$user", "$_GET",
        "$target"}``.

        Superglobal keys are also extracted as pseudo-variables,
        so ``$_GET['target']`` yields both ``$_GET`` and
        ``$target``. Without this, a finding whose evidence is
        ``file_get_contents($_GET['target'])`` would falsely
        mismatch against an LLM that says ``$target``.
        """
        if not text:
            return set()
        out = set(re.findall(r"\$\w+", text))
        for m in re.finditer(
            r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION|ENV)"
            r"\s*\[\s*['\"](\w+)['\"]\s*\]",
            text,
        ):
            out.add(f"${m.group(1)}")
        return out

    def _variable_mismatch(
        self, finding: Finding, data: Dict[str, Any],
    ) -> bool:
        """True if the LLM referenced PHP variables that do not
        appear in the evidence line.

        Fires only when:
          * evidence contains at least one PHP variable, AND
          * the LLM's description or mitigation contains at
            least one PHP variable, AND
          * those two sets have zero overlap.

        In other words, the LLM is clearly talking about a
        different line. This is the class of hallucination that
        named ``$target`` instead of ``$plugin`` in the vulnweb
        admindash.php:218 finding.
        """
        if not isinstance(data, dict):
            return False

        evidence = (
            finding.evidence
            or finding.code_snippet
            or ""
        )
        evidence_vars = self._extract_php_vars(evidence)
        if not evidence_vars:
            return False  # not PHP, or no variables to anchor on

        prose = " ".join([
            str(data.get("specific_description") or ""),
            str(data.get("description") or ""),
            str(data.get("mitigation") or ""),
            str(data.get("remediation") or ""),
        ])
        llm_vars = self._extract_php_vars(prose)
        if not llm_vars:
            return False  # LLM said nothing specific

        return not (llm_vars & evidence_vars)

    def _retry_with_variable_focus(
        self,
        finding: Finding,
        context: str,
        previous_data: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Retry the LLM call with an explicit variable hint.

        Only invoked when ``_variable_mismatch`` returns True.
        Returns the new parsed JSON dict, or None if the retry
        itself failed (network error, empty response, parse
        failure).
        """
        if not self.client or not self.client.available:
            return None

        evidence = (
            finding.evidence
            or finding.code_snippet
            or ""
        )
        evidence_vars = self._extract_php_vars(evidence)
        previous_vars = self._extract_php_vars(
            " ".join([
                str(previous_data.get("specific_description") or ""),
                str(previous_data.get("description") or ""),
                str(previous_data.get("mitigation") or ""),
                str(previous_data.get("remediation") or ""),
            ])
        )

        hint = (
            f"\n\n"
            f"IMPORTANT CORRECTION:\n"
            f"The vulnerability is on exactly this line:\n"
            f"    {evidence.strip()[:400]}\n"
            f"\n"
            f"The variable(s) referenced in this line are: "
            f"{', '.join(sorted(evidence_vars))}\n"
            f"\n"
            f"Your previous analysis referenced "
            f"{', '.join(sorted(previous_vars)) or 'unknown variables'}"
            f", which do not appear in this line. You described "
            f"a different part of the file. Re-analyze ONLY this "
            f"line and reference only "
            f"{', '.join(sorted(evidence_vars))}."
        )

        try:
            return self.client.enrich_sast(
                rule_id=finding.rule_id or "",
                finding_type=self._finding_type(
                    finding.rule_id or "",
                ),
                language=detect_language(finding.file_path or ""),
                file_path=finding.file_path or "",
                line=finding.start_line or 0,
                severity=finding.severity,
                semgrep_message=(
                    (finding.description or "") + hint
                ),
                cwe=list(finding.cwe or []),
                owasp=list(finding.owasp or []),
                code_context=context,
            )
        except Exception as e:
            logger.debug("Variable-focus retry failed: %s", e)
            return None

    def _downgrade_variable_mismatch(
        self, finding: Finding, data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Force verdict to UNCERTAIN and add a manual-review note.

        The LLM's original description, impact, and mitigation are
        kept so a human reviewer can see what it said and verify.
        Only the verdict and confidence are forced.
        """
        evidence = (
            finding.evidence
            or finding.code_snippet
            or ""
        )
        evidence_vars = ", ".join(
            sorted(self._extract_php_vars(evidence))
        )

        note = (
            "[LLM referenced variables that do not appear in "
            "the evidence line. The evidence refers to "
            f"{evidence_vars or 'no PHP variables'}, but the "
            "analysis described something else. Manual review "
            "required.]"
        )

        out = dict(data)  # copy so we don't mutate caller's dict

        if is_honest():
            # Honest mode: keep the model's verdict, confidence and
            # severity. The mismatch is a review signal, so record a
            # note instead of forcing an UNCERTAIN / LOW downgrade.
            existing = str(out.get("reasoning") or "").strip()
            out["reasoning"] = (
                (existing + "\n\n" + note) if existing else note
            )
            return out

        out["verdict"] = "UNCERTAIN"
        out["confidence"] = "LOW"
        out["fp_probability"] = 50

        existing = str(out.get("reasoning") or "").strip()
        out["reasoning"] = (
            (existing + "\n\n" + note) if existing else note
        )
        return out

    # ----------------------------------------------------------------
    def _build_code_context(self, finding: Finding) -> str:
        ftype = self._finding_type(finding.rule_id)
        if ftype == "SCA":
            base = (
                "Dependency context (no source code - this is an "
                "SCA finding):\n"
                + (finding.code_snippet or "")
            )
            extra = self._find_package_usage(finding)
            if extra:
                base += (
                    "\n\nPackage usage found in codebase:\n"
                    + extra
                )
            return base
        if ftype == "SECRET":
            return (
                "Redacted secret context:\n"
                + (finding.code_snippet or "")
            )

        ctx = extract_function_context(
            finding.file_path or "",
            finding.start_line or 0,
            max_lines=self.context_lines,
        )
        if not ctx or "source not available" in ctx:
            ctx = extract_context(
                finding.file_path or "",
                finding.start_line or 0,
                self.context_lines,
            )
        if len(ctx) > self.max_context_chars:
            half = self.max_context_chars // 2
            ctx = (
                ctx[:half] + "\n... [truncated] ...\n" + ctx[-half:]
            )
        return ctx

    def _find_package_usage(self, finding: Finding) -> str:
        m = re.search(
            r"Package:\s*(\S+)", finding.code_snippet or "",
        )
        if not m:
            return ""
        pkg = m.group(1)
        pkg_re = re.escape(pkg)

        root = (
            Path(finding.file_path).parent
            if finding.file_path else Path(".")
        )
        if not root.exists():
            return ""

        hits: List[str] = []
        exts = {
            ".cs", ".py", ".js", ".jsx", ".ts", ".tsx", ".java",
            ".go", ".rb", ".php", ".kt", ".scala", ".swift",
        }
        try:
            for src in root.rglob("*"):
                if len(hits) >= 5:
                    break
                if not src.is_file():
                    continue
                if src.suffix.lower() not in exts:
                    continue
                try:
                    text = src.read_text(
                        encoding="utf-8-sig", errors="replace",
                    )
                except OSError:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if re.search(pkg_re, line, re.IGNORECASE):
                        hits.append(
                            f"{src.name}:{i}: {line.strip()[:120]}"
                        )
                        break
        except OSError:
            pass
        return "\n".join(hits)

    # ----------------------------------------------------------------
    def _cache_key(self, finding: Finding) -> str:
        if finding.rule_id.startswith(("SCA:", "SECRET:")):
            ctx = finding.code_snippet or ""
        else:
            ctx = extract_function_context(
                finding.file_path or "",
                finding.start_line or 0,
                max_lines=self.context_lines,
            )
        model_name = self.client.model_for("triage")
        cwe_key = ",".join(sorted(
            c.upper() for c in (finding.cwe or [])
        ))
        return DiskCache.make_key(
            model_name,
            finding.rule_id,
            cwe_key,
            finding.start_line,
            ctx,
        )

    # ----------------------------------------------------------------
    def _apply(self, finding: Finding, data: Dict[str, Any]) -> None:
        logger.debug(
            "LLM_RAW [%s]\n"
            "  keys=%s\n"
            "  verdict=%r\n"
            "  confidence=%r\n"
            "  specific_description=%r\n"
            "  impact=%r\n"
            "  mitigation=%r\n"
            "  code_patch=%r",
            finding.rule_id,
            sorted(data.keys()) if isinstance(data, dict)
            else "NOT_A_DICT",
            data.get("verdict"),
            data.get("confidence"),
            (data.get("specific_description")
             or data.get("description") or "")[:80],
            (data.get("impact")
             or data.get("business_impact") or "")[:80],
            (data.get("mitigation")
             or data.get("remediation") or "")[:80],
            (data.get("code_patch")
             or data.get("patch") or "")[:80],
        )

        finding.verdict = Verdict.from_any(data.get("verdict")).value
        finding.confidence = Confidence.from_any(
            data.get("confidence")
        ).value

        finding.reasoning = _clean_for_storage(
            self._safe_str(_get_field(data, *_REASONING_KEYS))
        )
        description = _clean_for_storage(
            self._safe_str(_get_field(data, *_DESC_KEYS))
        )
        if description:
            finding.description = description
        finding.impact = _clean_for_storage(
            self._safe_str(_get_field(data, *_IMPACT_KEYS))
        )
        mitigation = _clean_for_storage(
            self._safe_str(_get_field(data, *_MITIGATION_KEYS))
        )
        finding.mitigation = sanitize_mitigation(
            mitigation, finding,
        )

        finding.code_patch = _clean_code_for_storage(
            self._safe_str(_get_field(data, *_PATCH_KEYS))
        )

        refs = data.get("references")
        if isinstance(refs, list):
            finding.references = [
                str(r) for r in refs if str(r).strip()
            ]

        ftype = self._finding_type(finding.rule_id)

        if ftype in ("SCA", "SECRET") and finding.code_patch:
            finding.code_patch = ""

        if (
            finding.verdict == Verdict.TRUE_POSITIVE.value
            and not finding.description
            and not finding.reasoning
        ):
            logger.debug(
                "DOWNGRADE_1 [%s]: no description and no reasoning",
                finding.rule_id,
            )
            if not is_honest():
                finding.verdict = Verdict.UNCERTAIN.value
                finding.confidence = "LOW"
                finding.reasoning = (
                    (finding.reasoning + "\n"
                     if finding.reasoning else "")
                    + "Downgraded: LLM did not provide sufficient "
                      "justification."
                )
            else:
                # Honest mode: preserve the model's verdict and
                # severity; flag missing prose for review instead.
                finding.reasoning = (
                    (finding.reasoning + "\n"
                     if finding.reasoning else "")
                    + "[Review: LLM provided no description and no "
                      "reasoning. Manual review required.]"
                )

        if finding.verdict == Verdict.TRUE_POSITIVE.value:
            missing = []
            if not finding.description:
                missing.append("specific_description")
            if not finding.impact:
                missing.append("impact")
            if not finding.mitigation:
                missing.append("mitigation")
            if missing:
                logger.debug(
                    "DOWNGRADE_2 [%s]: missing fields = %s",
                    finding.rule_id, missing,
                )
                if not is_honest():
                    finding.verdict = Verdict.UNCERTAIN.value
                    finding.confidence = "LOW"
                    finding.reasoning = (
                        (finding.reasoning + "\n"
                         if finding.reasoning else "")
                        + "[Downgraded from TRUE_POSITIVE: LLM omitted "
                          f"required fields ({', '.join(missing)}). "
                          "Manual review required.]"
                    )
                else:
                    # Honest mode: preserve verdict and severity; the
                    # missing fields are a review note, not a downgrade.
                    finding.reasoning = (
                        (finding.reasoning + "\n"
                         if finding.reasoning else "")
                        + "[Review: LLM omitted fields "
                          f"({', '.join(missing)}). "
                          "Manual review required.]"
                    )

        # Populate numeric confidence_score.
        try:
            fp = int(data.get("fp_probability") or -1)
        except (TypeError, ValueError):
            fp = -1
        if fp >= 0:
            if finding.verdict == Verdict.TRUE_POSITIVE.value:
                finding.confidence_score = max(0, 100 - fp)
            elif finding.verdict == Verdict.FALSE_POSITIVE.value:
                finding.confidence_score = fp
            else:
                finding.confidence_score = 50
        else:
            finding.confidence_score = {
                "HIGH": 85, "MEDIUM": 65, "LOW": 40,
            }.get((finding.confidence or "").upper(), 50)

        finding._patch_was_rejected = False
        if finding.code_patch:
            lang = detect_language(finding.file_path or "")
            ok, reason = validate_patch(
                finding.code_patch, language_hint=lang,
            )
            if not ok:
                logger.debug(
                    "PATCH_REJECTED [%s]: %s",
                    finding.rule_id, reason,
                )
                finding.reasoning = (
                    (finding.reasoning + "\n"
                     if finding.reasoning else "")
                    + f"[Suggested patch was rejected by the "
                      f"validator: {reason}. Manual remediation "
                      f"required.]"
                )
                finding.code_patch = ""
                finding._patch_was_rejected = True

        if (
            finding.verdict == Verdict.TRUE_POSITIVE.value
            and finding.confidence == "LOW"
        ):
            note = "[Low confidence - manual review recommended]"
            if note not in finding.reasoning:
                finding.reasoning = (
                    finding.reasoning + "\n" + note
                ).strip()

        logger.debug(
            "AFTER_APPLY [%s]: verdict=%s confidence=%s score=%s",
            finding.rule_id, finding.verdict, finding.confidence,
            finding.confidence_score,
        )

    @staticmethod
    def _safe_str(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (list, tuple)):
            return "\n".join(str(v) for v in value)
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False)
        return str(value)

    # ----------------------------------------------------------------
    def _should_second_pass(self, finding: Finding) -> bool:
        if finding.verdict != Verdict.TRUE_POSITIVE.value:
            return False
        if finding.code_patch:
            return False
        if self._finding_type(finding.rule_id) != "SAST":
            return False
        if getattr(finding, "_patch_was_rejected", False):
            return False
        sev = (finding.severity or "").upper()
        return sev in ("CRITICAL", "HIGH")

    def _second_pass_patch(self, finding: Finding) -> str:
        logger.debug(
            "SECOND_PASS [%s]: requesting patch (severity=%s)",
            finding.rule_id, finding.severity,
        )
        try:
            code_context = self._build_code_context(finding)
        except Exception as e:
            logger.debug(
                "SECOND_PASS [%s]: context build failed: %s",
                finding.rule_id, e,
            )
            return ""

        prompt = _PATCH_PROMPT_TEMPLATE.format(
            rule_id=finding.rule_id,
            language=detect_language(finding.file_path or ""),
            file_path=finding.file_path or "",
            line=finding.start_line or 0,
            description=(finding.description or "")[:400],
            cwe=", ".join(finding.cwe) if finding.cwe else "n/a",
            code_context=code_context,
        )

        try:
            raw = self.client.generate(
                prompt,
                json_mode=True,
                max_tokens=900,
                purpose="patch",
            )
        except Exception as e:
            logger.debug(
                "SECOND_PASS [%s]: LLM call failed: %s",
                finding.rule_id, e,
            )
            return ""

        if not raw:
            return ""

        data = self._parse_json_object(raw)
        if not data:
            return ""

        patch = _clean_code_for_storage(
            self._safe_str(_get_field(data, *_PATCH_KEYS))
        )
        if not patch:
            return ""

        lang = detect_language(finding.file_path or "")
        ok, reason = validate_patch(patch, language_hint=lang)
        if not ok:
            logger.debug(
                "SECOND_PASS [%s]: patch rejected: %s",
                finding.rule_id, reason,
            )
            return ""

        logger.debug(
            "SECOND_PASS [%s]: patch accepted (%d chars)",
            finding.rule_id, len(patch),
        )
        return patch

    @staticmethod
    def _parse_json_object(
        text: str,
    ) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        cleaned = text.strip()
        cleaned = re.sub(
            r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE,
        )
        cleaned = re.sub(r"\s*```$", "", cleaned)
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            pass
        from shared.llm_client import _find_balanced_object
        candidate = _find_balanced_object(cleaned)
        if not candidate:
            return None
        candidate = re.sub(r",(\s*[}\]])", r"\1", candidate)
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            return None

    # ----------------------------------------------------------------
    def _run_evidence_first(self, finding: Finding) -> str:
        try:
            code_context = self._build_code_context(finding)
        except Exception:
            return ""
        vuln_class = self._vuln_class(finding)
        hint = _EVIDENCE_HINTS.get(vuln_class, "")
        prompt = _EVIDENCE_PROMPT_TEMPLATE.format(
            rule_id=finding.rule_id,
            code_context=code_context,
        )
        if hint:
            prompt += f"\n\nSpecific hint for this class:\n{hint}"
        try:
            raw = self.client.generate(
                prompt, json_mode=False, max_tokens=400,
                purpose="triage",
            )
        except Exception:
            return ""
        return (raw or "").strip()

    # ----------------------------------------------------------------
    def _precheck_sanitized(
        self, finding: Finding, code_context: str,
    ) -> Optional[Dict[str, Any]]:
        """Ask the model one specific question: is a sanitizer on
        the sink path? Returns the parsed dict, or None if skipped.
        """
        vuln_class = self._vuln_class(finding)
        if vuln_class not in _SANITIZER_PRECHECK_CLASSES:
            return None
        if not (self.client and self.client.available):
            return None

        line_text = ""
        for line in (code_context or "").splitlines():
            if line.startswith(">>"):
                line_text = line[3:].strip()
                break
        sink = ""
        for tok in ("executeQuery", "executeUpdate", "execute(",
                    "getWriter", "write(", "sendRedirect", "eval(",
                    "exec(", "include", "require", "fetch(", "open("):
            if tok in line_text:
                sink = tok
                break
        raw_value = ""
        m = re.search(r"\b([A-Za-z_]\w{2,40})\b", line_text or "")
        if m:
            raw_value = m.group(1)

        try:
            return self.client.check_sanitized(
                rule_id=finding.rule_id or "",
                vuln_class=vuln_class,
                line=finding.start_line or 0,
                line_text=line_text,
                raw_value=raw_value,
                sink=sink,
                code_context=code_context,
            )
        except Exception as e:
            logger.debug("Sanitizer pre-check failed: %s", e)
            return None

    # ----------------------------------------------------------------
    def analyze(self, finding: Finding) -> Finding:
        cache_key = self._cache_key(finding)
        precheck_advisory = ""
        cached = self.cache.get(cache_key)
        if cached:
            logger.debug("CACHE_HIT [%s]", finding.rule_id)
            self._apply(finding, cached)
            if self._should_second_pass(finding):
                patch = self._second_pass_patch(finding)
                if patch:
                    finding.code_patch = patch
            return finding

        logger.debug(
            "CACHE_MISS [%s] - calling LLM", finding.rule_id,
        )

        try:
            code_context = self._build_code_context(finding)
        except Exception as e:
            logger.error("Prompt context build failed: %s", e)
            finding.verdict = Verdict.ERROR.value
            finding.reasoning = f"Prompt construction failed: {e}"
            return finding

        # Cheap sanitizer pre-check.
        pre = self._precheck_sanitized(finding, code_context)
        if pre is not None:
            sanitized = bool(pre.get("sanitized"))
            try:
                fp_prob = int(pre.get("fp_probability") or 0)
            except (TypeError, ValueError):
                fp_prob = 0

            if sanitized and fp_prob >= 80:
                precheck_note = (
                    f"Pre-check identified a sanitizer on the "
                    f"sink path: {pre.get('sanitizer_call', '')}. "
                    f"{pre.get('reasoning', '')}"
                )
                if not is_honest():
                    finding.verdict = Verdict.FALSE_POSITIVE.value
                    finding.confidence = "HIGH"
                    finding.confidence_score = max(0, 100 - fp_prob)
                    finding.reasoning = precheck_note
                    self.cache.put(cache_key, {
                        "verdict": finding.verdict,
                        "confidence": finding.confidence,
                        "reasoning": finding.reasoning,
                        "fp_probability": fp_prob,
                        "specific_description": "",
                        "impact": "",
                        "mitigation": "",
                        "code_patch": "",
                    })
                    logger.debug(
                        "PRECHECK_FP [%s]: sanitizer=%r fp=%d",
                        finding.rule_id,
                        pre.get("sanitizer_call", ""), fp_prob,
                    )
                    return finding
                # Honest mode: this cheap heuristic is diagnostic only.
                # Do not finalise or cache a FALSE_POSITIVE from it;
                # continue to full triage and keep the signal in
                # reasoning (appended after _apply below).
                precheck_advisory = precheck_note

            if sanitized:
                code_context = (
                    "## Pre-check: sanitizer likely present\n"
                    f"The cheap sanitizer pre-check found: "
                    f"{pre.get('sanitizer_call', 'unspecified')} "
                    f"(fp_probability={fp_prob}). Verify this in "
                    f"the code below before returning a verdict.\n\n"
                    + code_context
                )
            else:
                code_context = (
                    "## Pre-check: no sanitizer found\n"
                    "The cheap sanitizer pre-check did not find a "
                    "sanitizer on the sink path. Proceed with "
                    "normal triage, but still verify by reading "
                    "the code.\n\n"
                    + code_context
                )

        evidence = ""
        if self.evidence_first and finding.source == "SAST":
            evidence = self._run_evidence_first(finding)

        if evidence:
            code_context = (
                f"## Pre-extracted evidence "
                f"(verify against code below)\n"
                f"{evidence}\n\n"
                f"## Code\n{code_context}"
            )

        data = self.client.enrich_sast(
            rule_id=finding.rule_id,
            finding_type=self._finding_type(finding.rule_id),
            language=detect_language(finding.file_path or ""),
            file_path=finding.file_path or "",
            line=finding.start_line or 0,
            severity=finding.severity,
            semgrep_message=finding.description,
            cwe=finding.cwe,
            owasp=finding.owasp,
            code_context=code_context,
        )

        # Truncated-salvage retry.
        if data and len(data) < _TRUNCATED_SALVAGE_THRESHOLD:
            logger.debug(
                "LLM_TRUNCATED [%s]: salvage recovered only %d "
                "fields - retrying with escape reminder",
                finding.rule_id, len(data),
            )
            data = self.client.enrich_sast(
                rule_id=finding.rule_id,
                finding_type=self._finding_type(finding.rule_id),
                language=detect_language(finding.file_path or ""),
                file_path=finding.file_path or "",
                line=finding.start_line or 0,
                severity=finding.severity,
                semgrep_message=(
                    (finding.description or "") + _ESCAPE_RETRY_NOTE
                ),
                cwe=finding.cwe,
                owasp=finding.owasp,
                code_context=code_context,
            )

        # Parse-fail retry.
        if not data:
            logger.debug(
                "LLM_EMPTY_OR_PARSE_FAIL [%s] - retrying once "
                "with escape reminder",
                finding.rule_id,
            )
            data = self.client.enrich_sast(
                rule_id=finding.rule_id,
                finding_type=self._finding_type(finding.rule_id),
                language=detect_language(finding.file_path or ""),
                file_path=finding.file_path or "",
                line=finding.start_line or 0,
                severity=finding.severity,
                semgrep_message=(
                    (finding.description or "") + _ESCAPE_RETRY_NOTE
                ),
                cwe=finding.cwe,
                owasp=finding.owasp,
                code_context=code_context,
            )

        if not data:
            logger.debug(
                "LLM_EMPTY [%s]: enrich_sast returned None "
                "even after retry",
                finding.rule_id,
            )
            finding.verdict = Verdict.ERROR.value
            finding.confidence = Confidence.UNKNOWN.value
            finding.reasoning = (
                "LLM response was not valid JSON and could not be "
                "salvaged after one retry. Manual review required."
            )
            return finding

        cleaned = self._clean_response_dict(data)
        cleaned = self._apply_fp_override(cleaned)

        # --- Variable-mismatch guard (v8) -------------------------
        # Detects the class of hallucination where the LLM names a
        # PHP variable that does not appear in the evidence line.
        # One retry with an explicit "use this variable" hint. If
        # the retry also mismatches, downgrade to UNCERTAIN and
        # move to filtered_findings on export. See the module
        # docstring for the concrete production example.
        variable_retry_done = False
        if self._variable_mismatch(finding, cleaned):
            logger.debug(
                "VARIABLE_MISMATCH [%s]: evidence vars=%s, "
                "llm vars=%s",
                finding.rule_id,
                sorted(self._extract_php_vars(
                    finding.evidence
                    or finding.code_snippet
                    or ""
                )),
                sorted(self._extract_php_vars(
                    " ".join([
                        str(cleaned.get("specific_description") or ""),
                        str(cleaned.get("mitigation") or ""),
                    ])
                )),
            )
            retried = self._retry_with_variable_focus(
                finding, code_context, cleaned,
            )
            variable_retry_done = True
            if retried is not None:
                retried_clean = self._clean_response_dict(retried)
                retried_clean = self._apply_fp_override(
                    retried_clean,
                )
                if not self._variable_mismatch(
                    finding, retried_clean,
                ):
                    cleaned = retried_clean
                    logger.debug(
                        "VARIABLE_MISMATCH [%s]: resolved on retry",
                        finding.rule_id,
                    )
                else:
                    cleaned = self._downgrade_variable_mismatch(
                        finding, retried_clean,
                    )
                    logger.debug(
                        "VARIABLE_MISMATCH [%s]: unresolved after "
                        "retry, downgraded to UNCERTAIN",
                        finding.rule_id,
                    )
            else:
                cleaned = self._downgrade_variable_mismatch(
                    finding, cleaned,
                )
                logger.debug(
                    "VARIABLE_MISMATCH [%s]: retry call failed, "
                    "downgraded to UNCERTAIN",
                    finding.rule_id,
                )

        # Ambiguity retry — skipped if the variable retry already
        # ran. One retry per finding, always.
        if not variable_retry_done and self._needs_retry(cleaned):
            logger.debug(
                "RETRY [%s]: ambiguous result (verdict=%s "
                "confidence=%s), retrying once",
                finding.rule_id,
                cleaned.get("verdict"),
                cleaned.get("confidence"),
            )
            retried = self._retry_triage(finding, code_context)
            if retried is not None:
                cleaned = self._clean_response_dict(retried)
                cleaned = self._apply_fp_override(cleaned)

        self._apply(finding, cleaned)
        if precheck_advisory:
            finding.reasoning = (
                f"[Advisory] {precheck_advisory}\n\n"
                + (finding.reasoning or "")
            ).strip()
        self.cache.put(cache_key, cleaned)

        if self._should_second_pass(finding):
            patch = self._second_pass_patch(finding)
            if patch:
                finding.code_patch = patch

        return finding

    @staticmethod
    def _clean_response_dict(
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not isinstance(data, dict):
            return data
        cleaned: Dict[str, Any] = {}
        for key, value in data.items():
            is_patch_key = key in _PATCH_KEY_SET
            if isinstance(value, str):
                cleaned[key] = (
                    _clean_code_for_storage(value)
                    if is_patch_key else _clean_for_storage(value)
                )
            elif isinstance(value, list):
                cleaned[key] = [
                    (
                        _clean_code_for_storage(v)
                        if is_patch_key else _clean_for_storage(v)
                    ) if isinstance(v, str) else v
                    for v in value
                ]
            else:
                cleaned[key] = value
        return cleaned

    def analyze_all(
        self,
        findings: List[Finding],
        progress_cb: Optional[
            Callable[[int, int, Finding], None]
        ] = None,
    ) -> None:
        total = len(findings)
        if total == 0:
            return
        if self.max_workers <= 1:
            for i, f in enumerate(findings, 1):
                self.analyze(f)
                if progress_cb:
                    progress_cb(i, total, f)
            return

        completed = 0
        with ThreadPoolExecutor(
            max_workers=self.max_workers,
        ) as pool:
            futures = {
                pool.submit(self.analyze, f): f for f in findings
            }
            for fut in as_completed(futures):
                f = futures[fut]
                try:
                    fut.result()
                except Exception as e:
                    logger.error(
                        "Parallel analyze failed: %s", e,
                    )
                    f.verdict = Verdict.ERROR.value
                    f.reasoning = f"Parallel analysis failed: {e}"
                completed += 1
                if progress_cb:
                    progress_cb(completed, total, f)