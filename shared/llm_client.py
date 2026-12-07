"""Ollama client with multi-host fallback and per-purpose models.

Design
------
Two orthogonal concepts:

  1. Purpose   - which task the model is doing (``triage`` /
                 ``patch`` / ``summary`` / ``dast``). Selects a
                 model name from the instance's configuration.

  2. Instance  - which Ollama server to call. The client tries
                 hosts in order: primary first, then fallbacks.

If the primary host fails for any reason (connection refused,
timeout, empty response), the client tries the next host in the
chain. Each host can specify its own model for each purpose, so
a fallback might be a smaller model on a weaker GPU.

Never raises on network failure — returns ``None`` so callers can
degrade to evidence-only mode.

Thread safety
-------------
``OllamaClient`` is safe to use from multiple threads. Mutation of
``_clients`` and ``_host_health`` is guarded by ``_lock``.
``LLMAnalyzer`` uses a ``ThreadPoolExecutor`` when
``ollama_max_workers > 1``; without this lock, parallel triage
races on those dicts.

SAST system prompts
-------------------
The SAST triage prompt is selected per-finding by the
``_system_prompt_for`` helper, keyed on the finding type (SAST,
SCA, SECRET) and the primary CWE. The prior single monolithic
prompt mixed SQL, XSS, SSRF, path traversal, deserialization, SCA,
and secrets rules; small local models (llama3.1:8b, qwen2.5:14b)
degrade under that load. Focused prompts produce consistently
better triage and fewer hallucinated patches.

The shared ``_SAST_SYSTEM_BASE`` carries the universal rules
(JSON-only output, reference real identifiers, confidence
semantics, no LaTeX, JSON-escape discipline). Each class prompt
appends only the rules that apply. Findings whose primary CWE is
not in the known set fall back to the original
``SAST_SYSTEM_PROMPT``.

Bump ``PROMPT_VERSION`` whenever any prompt text changes; the
DiskCache key includes it, so a bump invalidates stale entries.

DAST category resolution
------------------------
The DAST scanner produces rule IDs in several shapes:

  DAST:XSS-CONFIRMED                          (dynamic_tester)
  DAST:XHR:XSS-CONFIRMED                      (xhr_walker)
  DAST:OPENAPI:SQLI-CONFIRMED                 (openapi_walker)
  DAST:GRAPHQL:XSS-CONFIRMED                  (graphql_walker)
  DAST:GRAPHQL_INTROSPECTION-CONFIRMED        (graphql_checks)
  DAST:HOST_HEADER-CONFIRMED                  (host_header_checks)
  DAST:LOG4SHELL-PROBABLE                     (log4shell_checks)

And callers sometimes pass just the human-readable category
(``"SQL Injection"``, ``"Default Page Exposure"``) or the
canonical short key (``"sqli"``, ``"xss"``). ``_dast_type_hints``
normalizes every one of these forms:

  1. Strip known section prefixes (``dast:``, ``graphql:``, ...).
  2. Strip ``-confirmed`` or ``-probable`` suffix.
  3. Resolve via ``_CATEGORY_ALIASES`` — which covers both the
     label form (``"sql injection"``), the rule-ID-derived form
     (``"graphql_introspection"``), and the canonical form.
  4. Retry after stripping a trailing ``" injection"``.

Blind (OOB-confirmed) categories
--------------------------------
When the OOB collaborator is enabled, the DAST scanner emits
findings whose ``evidence_type`` is ``"oob"``. Their categories
are "blind xxe", "blind ssrf", "blind rce", and "blind sqli" —
distinct from the in-band categories because the triage rules
differ: an OOB callback with the correct correlation ID is
definitive proof, and the LLM must not attempt to downgrade the
finding by re-reading a response body that carries no signal.

Recommended model assignment
----------------------------
  * triage  - a strong reasoning/coding model
              (e.g. ``deepseek-coder-v2:16b``)
  * patch   - the same strong model, or a dedicated coder
  * summary - a fast prose model
              (e.g. ``llama3.1:8b`` or ``qwen2.5:7b``)
  * dast    - a structured-output-friendly model
              (e.g. ``qwen2.5:14b``)
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import ollama

logger = logging.getLogger(__name__)


# Bump this whenever prompt text, response schema, or the downstream
# validator changes. Bumping forces the cache to be re-populated.
PROMPT_VERSION = "v10"


# ====================================================================
# Host/model binding
# ====================================================================
@dataclass
class OllamaInstance:
    """One Ollama server with per-purpose model names."""

    host: str
    model: str = "llama3.1:8b"
    model_triage: str = ""
    model_patch: str = ""
    model_summary: str = ""
    model_dast: str = ""

    def model_for(self, purpose: str) -> str:
        """Return the model name for a purpose on this instance.

        Falls back to the instance default if the override is
        empty.
        """
        overrides = {
            "triage": self.model_triage,
            "patch": self.model_patch,
            "summary": self.model_summary,
            "dast": self.model_dast,
        }
        override = overrides.get(purpose, "")
        return override or self.model

    def __repr__(self) -> str:
        return f"OllamaInstance({self.host}, model={self.model})"


# ====================================================================
# SAST prompts
# ====================================================================
_SAST_SYSTEM_BASE = (
    "You are a senior application security engineer triaging SAST "
    "findings.\n"
    "\n"
    "Strict rules:\n"
    "  1. Respond with valid JSON only. No markdown fences. No text "
    "before or after the object.\n"
    "  2. Reference ACTUAL identifiers, functions, packages, and "
    "line numbers from the provided context.\n"
    "  3. Do NOT invent code. If context is insufficient, return "
    "UNCERTAIN.\n"
    "  4. If the pattern is sanitized, unreachable, in test/mock "
    "code, or a known-safe idiom, return FALSE_POSITIVE.\n"
    "  5. Confidence must reflect evidence strength: HIGH means the "
    "code clearly shows reachability; MEDIUM means strong signal "
    "with assumptions; LOW means thin context.\n"
    "  6. Never use LaTeX or Markdown. Plain source code only. No "
    "code fences. Do not write \\\\text{} or \\( \\) or backticks.\n"
    "  7. Ensure parentheses and braces are balanced in any patch "
    "you produce.\n"
    "  8. Do NOT suggest deprecated APIs. For PHP, do not use "
    "FILTER_SANITIZE_STRING (removed in 8.1). Do not pass a FILTER_ "
    "constant to file_get_contents.\n"
    "  9. NEVER invent method names. Use only methods that appear "
    "in the source or in the language's standard library. Casing "
    "matters: ToLowerInvariant, not ToolerInvariant.\n"
    "  10. The specific_description, impact, and mitigation fields "
    "MUST be populated for TRUE_POSITIVE findings.\n"
    "  11. JSON ESCAPE DISCIPLINE. When a string value contains a "
    "double quote (e.g. Java: String sql = \"SELECT ...\"), "
    "escape every inner quote as \\\". Escape every backslash as "
    "\\\\. Escape every newline as \\n. If you cannot produce a "
    "valid JSON object because a code snippet contains too many "
    "escapes, OMIT the code_patch field entirely rather than "
    "breaking the object. A missing patch is recoverable; an "
    "unparseable object is not.\n"
    "\n"
    "SANITIZER AWARENESS — read the full context before deciding.\n"
    "The single largest source of false positives is reporting a "
    "sanitized value as tainted. Before returning TRUE_POSITIVE, "
    "verify that the value reaching the sink is NOT passed through "
    "any of the sanitizers below. If it is, return FALSE_POSITIVE "
    "with HIGH confidence.\n"
    "\n"
    "Java sanitizers to recognise (name matches are case-sensitive):\n"
    "  SQL:    java.sql.PreparedStatement with setString/setInt/...\n"
    "          org.owasp.esapi.ESAPI.encoder().encodeForSQL(...)\n"
    "  XSS:    org.owasp.encoder.Encode.forHtml(...)\n"
    "          org.owasp.encoder.Encode.forHtmlAttribute(...)\n"
    "          org.owasp.encoder.Encode.forHtmlContent(...)\n"
    "          org.owasp.encoder.Encode.forJavaScript(...)\n"
    "          org.owasp.encoder.Encode.forUri(...)\n"
    "          org.springframework.web.util.HtmlUtils.htmlEscape(...)\n"
    "          org.apache.commons.text.StringEscapeUtils.escapeHtml4(...)\n"
    "  Command: org.owasp.esapi.ESAPI.encoder().encodeForOS(...)\n"
    "  LDAP:   org.owasp.esapi.ESAPI.encoder().encodeForLDAP(...)\n"
    "          org.owasp.esapi.ESAPI.encoder().encodeForDN(...)\n"
    "  XPath:  org.owasp.esapi.ESAPI.encoder().encodeForXPath(...)\n"
    "  Path:   org.apache.commons.io.FilenameUtils.getName(...)\n"
    "          File.getCanonicalFile() followed by a startsWith check\n"
    "\n"
    "C# sanitizers to recognise:\n"
    "  SQL:    SqlCommand with @Name parameters and AddWithValue\n"
    "  XSS:    System.Web.HttpUtility.HtmlEncode(...)\n"
    "          Microsoft.Security.Application.Encoder.HtmlEncode(...)\n"
    "  Command: ProcessStartInfo with UseShellExecute = false\n"
    "  Path:   System.IO.Path.GetFileName(...) with a base-dir check\n"
    "\n"
    "Python sanitizers to recognise:\n"
    "  SQL:    cursor.execute(\"... %s\", (value,)) — parameterised\n"
    "  XSS:    markupsafe.escape(...), django.utils.html.escape(...)\n"
    "          jinja2 with autoescape=True\n"
    "  Command: subprocess.run([...], shell=False)\n"
    "  Path:   os.path.realpath(...) combined with a commonpath check\n"
    "\n"
    "PHP sanitizers to recognise:\n"
    "  SQL:    PDO::prepare with bindParam/bindValue, or mysqli::prepare\n"
    "  XSS:    htmlspecialchars($x, ENT_QUOTES, 'UTF-8')\n"
    "  Command: escapeshellarg(...), escapeshellcmd(...)\n"
    "  Path:   basename($x) combined with a fixed base directory\n"
    "\n"
    "When both a vulnerable form and a sanitized form of the same "
    "code appear in the file, prefer the sanitized form: a single "
    "sanitizer call that reaches the sink disables the finding.\n"
    "\n"
    "Respond using exactly this JSON schema and nothing else:\n"
    "{\n"
    "  \"verdict\": \"TRUE_POSITIVE\" | \"FALSE_POSITIVE\" | "
    "\"UNCERTAIN\",\n"
    "  \"fp_probability\": 0-100,\n"
    "  \"confidence\": \"HIGH\" | \"MEDIUM\" | \"LOW\",\n"
    "  \"reasoning\": \"string\",\n"
    "  \"specific_description\": \"string\",\n"
    "  \"impact\": \"string\",\n"
    "  \"mitigation\": \"string\",\n"
    "  \"code_patch\": \"string\",\n"
    "  \"references\": [\"url\"]\n"
    "}\n"
    "\n"
    "fp_probability is a numeric self-assessment: 0 means you are "
    "certain the finding is a true positive; 100 means you are "
    "certain it is a false positive. It MUST agree with the "
    "verdict. A verdict of FALSE_POSITIVE with fp_probability "
    "below 80 is contradictory and will be rejected.\n"
)

_SAST_SYSTEM_SQLI = _SAST_SYSTEM_BASE + (
    "\n"
    "SQL injection specifics:\n"
    "  - The vulnerable line concatenates or interpolates untrusted "
    "input into a SQL command.\n"
    "  - The remediation is a parameterized query. Language rules:\n"
    "      * C# / ADO.NET: SqlCommand with @Name parameters and "
    "cmd.Parameters.AddWithValue(\"@Name\", value). Positional "
    "placeholders (?) are NOT supported by SqlCommand or "
    "SqliteCommand.\n"
    "      * Java / JDBC: PreparedStatement with ? placeholders and "
    "statement.setString(1, value).\n"
    "      * Python: cursor.execute(\"SELECT ... WHERE x = %s\", "
    "(value,)).\n"
    "      * PHP: $stmt = $conn->prepare(\"SELECT ... WHERE x = "
    ":x\"); $stmt->bindParam(\":x\", $value); $stmt->execute();\n"
    "  - NEVER parameterize table or column names — ADO.NET and "
    "most drivers do not support binding identifiers. Use an "
    "allow-list instead.\n"
    "  - If the vulnerable line constructs the query and the "
    "execute call is on a different line, the fix belongs on the "
    "construction line.\n"
    "  - Do NOT replace string interpolation with a new string "
    "interpolation of a different variable. The values must be "
    "bound parameters.\n"
    "\n"
    "Worked examples:\n"
    "\n"
    "EXAMPLE 1 — FALSE POSITIVE\n"
    "  Line 42: stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" "
    "+ Encode.forSql(request.getParameter(\"name\")) + \"'\");\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 92\n"
    "  Reasoning: The value reaching executeQuery is passed through "
    "a sanitizer. The raw parameter is wrapped in a call that "
    "encodes it for the SQL context before concatenation. No raw "
    "user input reaches the SQL string.\n"
    "\n"
    "EXAMPLE 2 — TRUE POSITIVE\n"
    "  Line 42: stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" "
    "+ request.getParameter(\"name\") + \"'\");\n"
    "  Verdict: TRUE_POSITIVE\n"
    "  fp_probability: 5\n"
    "  Reasoning: Raw request.getParameter is concatenated into the "
    "SQL string with no sanitizer on the path. An attacker "
    "controls the query text.\n"
    "\n"
    "EXAMPLE 3 — FALSE POSITIVE (parameterised)\n"
    "  Line 42: PreparedStatement ps = conn.prepareStatement(\"SELECT * "
    "FROM users WHERE name = ?\"); ps.setString(1, "
    "request.getParameter(\"name\")); ps.executeQuery();\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 95\n"
    "  Reasoning: The untrusted value is bound via setString, not "
    "concatenated. The placeholder ? is the parameter marker.\n"
    "\n"
    "EXAMPLE 4 — TRUE POSITIVE (sanitizer on the wrong value)\n"
    "  Line 42: String sql = \"SELECT * FROM users WHERE id = \" + "
    "request.getParameter(\"id\"); Encode.forHtml(sql); "
    "stmt.executeQuery(sql);\n"
    "  Verdict: TRUE_POSITIVE\n"
    "  fp_probability: 10\n"
    "  Reasoning: A sanitizer is called, but its result is discarded "
    "and the unsanitized string is passed to executeQuery. The "
    "sanitizer's return value never reaches the sink.\n"
)

_SAST_SYSTEM_XSS = _SAST_SYSTEM_BASE + (
    "\n"
    "Cross-site scripting specifics:\n"
    "  - Untrusted input reaches an HTML or JavaScript sink "
    "without encoding.\n"
    "  - Remediation belongs at the SINK (output encoding), not "
    "on input. Do not sanitize on input; that loses data.\n"
    "  - Language-appropriate encoders:\n"
    "      * C# / ASP.NET: HttpUtility.HtmlEncode, "
    "Server.HtmlEncode, or the Razor @ model (auto-encoded).\n"
    "      * Java / Spring: HtmlUtils.htmlEscape or a templating "
    "engine with auto-escaping.\n"
    "      * PHP: htmlspecialchars($var, ENT_QUOTES, 'UTF-8').\n"
    "      * Python: markupsafe.escape or a template engine with "
    "auto-escape enabled.\n"
    "      * JavaScript: element.textContent (not innerHTML), or a "
    "context-aware library.\n"
    "  - Also recommend a strict Content-Security-Policy as "
    "defense in depth.\n"
    "\n"
    "Worked examples:\n"
    "\n"
    "EXAMPLE 1 — FALSE POSITIVE (html-encoded)\n"
    "  Line 30: response.getWriter().println(\"<b>\" + "
    "Encode.forHtml(param) + \"</b>\");\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 90\n"
    "  Reasoning: The parameter passes through the OWASP Encoder's "
    "HTML context encoder before reaching the println sink. "
    "HTML-special characters are escaped.\n"
    "\n"
    "EXAMPLE 2 — TRUE POSITIVE\n"
    "  Line 30: response.getWriter().println(\"<b>\" + "
    "request.getParameter(\"name\") + \"</b>\");\n"
    "  Verdict: TRUE_POSITIVE\n"
    "  fp_probability: 5\n"
    "  Reasoning: Raw request parameter is written to the response "
    "body unescaped. An attacker controls HTML content.\n"
    "\n"
    "EXAMPLE 3 — FALSE POSITIVE (templating auto-escape)\n"
    "  Line 30: return render_template(\"page.html\", name=param);\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 88\n"
    "  Reasoning: Flask's Jinja2 environment auto-escapes template "
    "variables by default. Unless autoescape has been explicitly "
    "disabled in this template's environment, the value is safe.\n"
    "\n"
    "EXAMPLE 4 — TRUE POSITIVE (SafeString marked)\n"
    "  Line 30: return render_template(\"page.html\", "
    "name=Markup(param));\n"
    "  Verdict: TRUE_POSITIVE\n"
    "  fp_probability: 15\n"
    "  Reasoning: Markup() marks the value as pre-sanitized, which "
    "disables Jinja2's auto-escaping for this variable. The raw "
    "parameter reaches the response body unescaped.\n"
)

_SAST_SYSTEM_RCE = _SAST_SYSTEM_BASE + (
    "\n"
    "Command injection / RCE specifics:\n"
    "  - Untrusted input reaches a shell, exec, or process-spawn "
    "call.\n"
    "  - Sanitizers to recognise (return FALSE_POSITIVE if any "
    "appears on the sink path):\n"
    "      * Java:   ProcessBuilder with a List<String>; "
    "Runtime.exec(String[]) overload; "
    "ESAPI.encoder().encodeForOS(...)\n"
    "      * C#:     ProcessStartInfo with UseShellExecute=false "
    "and ArgumentList.Add(...); no string concatenation into "
    "Arguments\n"
    "      * Python: subprocess.run([...], shell=False); "
    "shlex.quote(...) as a last resort; no os.system\n"
    "      * PHP:    escapeshellarg(...); escapeshellcmd(...); "
    "proc_open with an explicit argument array\n"
    "      * Node:   child_process.execFile(...); "
    "child_process.spawn(...) with an array and no shell:true\n"
    "  - Remediation: do not pass user input to a shell. Use a "
    "language-native API that takes an argument list and does not "
    "invoke a shell.\n"
    "  - If the code calls Runtime.exec(\"cmd \" + userInput) — "
    "single-string overload — that IS shell invocation and IS "
    "vulnerable. If it calls Runtime.exec(new String[]{\"cmd\", "
    "userInput}) — array overload — that is NOT vulnerable.\n"
)

_SAST_SYSTEM_PATH = _SAST_SYSTEM_BASE + (
    "\n"
    "Path traversal / file inclusion specifics:\n"
    "  - Untrusted input reaches a file path or an "
    "include/require.\n"
    "  - Sanitizers to recognise (return FALSE_POSITIVE if any "
    "appears on the sink path):\n"
    "      * Java:   FilenameUtils.getName(...); "
    "Paths.get(base, userInput).normalize() combined with a "
    "startsWith(base) check; getCanonicalPath() + startsWith\n"
    "      * C#:     Path.GetFileName(...) with a base-dir check; "
    "Path.GetFullPath(base, input) + StartsWith\n"
    "      * Python: os.path.basename(...); "
    "os.path.realpath(...) + os.path.commonpath([base, resolved]) "
    "== base; pathlib.Path(base, input).resolve() + "
    "is_relative_to(base)\n"
    "      * PHP:    basename($x) with a fixed base directory; "
    "realpath($x) with a str_starts_with check\n"
    "  - Do NOT treat escapeshellarg, htmlspecialchars, or any "
    "HTML/SQL encoder as a path sanitizer.\n"
    "  - Remediation:\n"
    "      * Resolve the untrusted path against a fixed base "
    "directory using the platform's realpath / canonicalization "
    "call.\n"
    "      * After resolution, verify the result still starts with "
    "the base directory.\n"
    "      * Reject any input containing '..', null bytes, or "
    "absolute prefixes.\n"
    "      * For include / require in PHP, map the input through an "
    "allow-list of known templates or plugin identifiers; do not "
    "pass user input directly.\n"
    "\n"
    "Worked examples:\n"
    "\n"
    "EXAMPLE 1 — FALSE POSITIVE (basename only)\n"
    "  Line 18: String path = BASE_DIR + File.separator + "
    "FilenameUtils.getName(request.getParameter(\"file\"));\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 88\n"
    "  Reasoning: FilenameUtils.getName strips any directory "
    "component from the input, so '..' segments cannot escape "
    "BASE_DIR. The value reaching the file API is a bare "
    "filename.\n"
    "\n"
    "EXAMPLE 2 — TRUE POSITIVE\n"
    "  Line 18: String path = BASE_DIR + File.separator + "
    "request.getParameter(\"file\");\n"
    "  Verdict: TRUE_POSITIVE\n"
    "  fp_probability: 5\n"
    "  Reasoning: Raw parameter is concatenated into the file "
    "path. An input of '../../etc/passwd' escapes BASE_DIR.\n"
    "\n"
    "EXAMPLE 3 — FALSE POSITIVE (canonical + allowlist)\n"
    "  Line 18: File f = new File(BASE_DIR, param); if (!"
    "f.getCanonicalPath().startsWith(BASE_DIR)) throw new "
    "SecurityException();\n"
    "  Verdict: FALSE_POSITIVE\n"
    "  fp_probability: 92\n"
    "  Reasoning: The canonical path is checked against the base "
    "directory before the file is opened. Paths escaping BASE_DIR "
    "raise a SecurityException.\n"
)

_SAST_SYSTEM_SSRF = _SAST_SYSTEM_BASE + (
    "\n"
    "Server-Side Request Forgery specifics:\n"
    "  - Untrusted input reaches a URL that the server fetches.\n"
    "  - Sanitizers to recognise (return FALSE_POSITIVE if any "
    "appears on the sink path):\n"
    "      * Host allow-list: request.getHost() compared against "
    "a Set<String> of permitted hosts\n"
    "      * Scheme restriction: URI.getScheme() checked for "
    "'http' or 'https' only\n"
    "      * IP range block: InetAddress resolved and checked "
    "against RFC1918 / loopback / link-local\n"
    "      * Private-IP block: any explicit deny of "
    "169.254.169.254, 10.x, 172.16-31.x, 192.168.x, ::1, fe80::\n"
    "  - Remediation:\n"
    "      * Validate the destination host against an allow-list of "
    "trusted hosts.\n"
    "      * Block RFC1918 addresses (10.0.0.0/8, 172.16.0.0/12, "
    "192.168.0.0/16), loopback, link-local, and cloud metadata "
    "endpoints (169.254.169.254, 100.100.100.200, "
    "metadata.google.internal).\n"
    "      * Disable automatic redirects, or re-validate the "
    "destination after every hop.\n"
    "      * Prefer a dedicated HTTP client that does not follow "
    "redirects by default.\n"
)

_SAST_SYSTEM_DESER = _SAST_SYSTEM_BASE + (
    "\n"
    "Insecure deserialization specifics:\n"
    "  - Untrusted data is deserialized with a serializer that can "
    "instantiate arbitrary types (Java ObjectInputStream, .NET "
    "BinaryFormatter, Python pickle, PHP unserialize, Ruby Marshal).\n"
    "  - Remediation:\n"
    "      * Replace the deserializer with a data-only format (JSON, "
    "protobuf, or a schema-defined binary format).\n"
    "      * If the current format is unavoidable, enforce an "
    "allow-list of permitted types and verify integrity with an "
    "HMAC that the attacker cannot forge.\n"
    "      * Never deserialize raw user input with a type-aware "
    "serializer.\n"
)

_SAST_SYSTEM_SCA = _SAST_SYSTEM_BASE + (
    "\n"
    "Software composition analysis specifics (rule ID starts with "
    "'SCA:'):\n"
    "  - The finding is a vulnerable third-party dependency.\n"
    "  - If the 'Package usage found in codebase' section does NOT "
    "reference the vulnerable package, and the package looks "
    "transitive or dev-only, prefer UNCERTAIN or FALSE_POSITIVE.\n"
    "  - If 'Fixed in' shows 'no fix available', recommend a "
    "workaround (config flag, input validation, WAF rule, or "
    "removing the dependency) instead of an upgrade.\n"
    "  - When recommending an upgrade, use the exact 'Fixed in' "
    "version when given.\n"
    "  - NEVER produce a code_patch for an SCA finding. Changes "
    "belong in the dependency manifest, not source code. Leave "
    "code_patch empty.\n"
)

_SAST_SYSTEM_SECRET = _SAST_SYSTEM_BASE + (
    "\n"
    "Secret detection specifics (rule ID starts with 'SECRET:'):\n"
    "  - The finding is a hardcoded credential, API key, token, "
    "private key, or connection string discovered in source.\n"
    "  - Return FALSE_POSITIVE when:\n"
    "      * The value is a documented placeholder: 'changeme', "
    "'YOUR_KEY_HERE', 'xxx', 'test', 'example', '<your-key>', "
    "'REPLACE_ME', 'TODO', 'FIXME', 'dummy', 'not-a-real-key'.\n"
    "      * The value is loaded from an environment variable at "
    "runtime and the finding only sees the fallback default "
    "(e.g. os.getenv('TOKEN', 'dev-default')).\n"
    "      * The value appears only inside a docstring, comment, "
    "or example block that is clearly documentation.\n"
    "      * The value is a public constant (e.g. a Google OAuth "
    "client ID, a Stripe publishable key beginning with 'pk_').\n"
    "      * The file path is under a test/ or fixture/ directory "
    "and the value is obviously synthetic.\n"
    "  - Return TRUE_POSITIVE when the value looks like a real "
    "credential: high entropy, matching the expected format for "
    "a known provider, and appearing in a non-test path.\n"
    "  - NEVER reproduce the secret value in reasoning, "
    "specific_description, impact, or mitigation. Refer to it as "
    "'the detected credential'.\n"
    "  - Mitigation is always: 'Remove the credential from "
    "source control. Move it to an environment variable or a "
    "secrets manager. Rotate the exposed credential immediately "
    "because it is now in git history.'\n"
    "  - NEVER produce a code_patch for a SECRET finding. Leave "
    "code_patch empty.\n"
)


def _system_prompt_for(
    finding_type: str, cwe: List[str],
) -> str:
    """Pick the SAST system prompt for a finding."""
    if finding_type == "SCA":
        return _SAST_SYSTEM_SCA
    if finding_type == "SECRET":
        return _SAST_SYSTEM_SECRET

    cwes = {c.upper() for c in (cwe or [])}
    if cwes & {"CWE-89", "CWE-943", "CWE-564"}:
        return _SAST_SYSTEM_SQLI
    if cwes & {"CWE-79", "CWE-80", "CWE-83", "CWE-87"}:
        return _SAST_SYSTEM_XSS
    if cwes & {"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-96"}:
        return _SAST_SYSTEM_RCE
    if cwes & {"CWE-22", "CWE-23", "CWE-98", "CWE-434"}:
        return _SAST_SYSTEM_PATH
    if cwes & {"CWE-918"}:
        return _SAST_SYSTEM_SSRF
    if cwes & {"CWE-502"}:
        return _SAST_SYSTEM_DESER

    return SAST_SYSTEM_PROMPT


_SAST_SANITIZER_CHECK_PROMPT = (
    "You are auditing a single SAST finding for a false positive "
    "caused by a sanitizer.\n"
    "\n"
    "FINDING\n"
    "  Rule:      {rule_id}\n"
    "  Class:     {vuln_class}\n"
    "  Line {line}: {line_text}\n"
    "  Raw value: {raw_value}\n"
    "  Sink:      {sink}\n"
    "\n"
    "FULL CONTEXT (read every line):\n"
    "{code_context}\n"
    "\n"
    "QUESTION\n"
    "Does the value reaching the sink pass through ANY sanitizer, "
    "encoder, parameter binder, or allow-list check that neutralises "
    "the vulnerability class? Look at every variable assignment, "
    "every function call, and every conditional between the source "
    "and the sink.\n"
    "\n"
    "Return JSON only. Escape every inner double quote as \\\" and "
    "every backslash as \\\\.\n"
    "{{\n"
    "  \"sanitized\": true | false,\n"
    "  \"sanitizer_call\": \"exact call from the context, or empty\",\n"
    "  \"fp_probability\": 0-100,\n"
    "  \"reasoning\": \"one sentence\"\n"
    "}}"
)

SAST_SYSTEM_PROMPT = (
    "You are a senior application security engineer performing triage of "
    "SAST, SCA, and secret findings.\n"
    "\n"
    "The finding may be one of three types (see the rule ID prefix):\n"
    "  - SAST   : a Semgrep code pattern match (no prefix)\n"
    "  - SCA    : a vulnerable dependency (rule ID starts with 'SCA:')\n"
    "  - SECRET : a hardcoded secret (rule ID starts with 'SECRET:')\n"
    "\n"
    "Your responsibilities:\n"
    "  - Decide if the finding is a TRUE_POSITIVE, FALSE_POSITIVE, or UNCERTAIN.\n"
    "  - Provide a SPECIFIC, evidence-grounded description.\n"
    "  - Provide a SPECIFIC, actionable mitigation (and patch if applicable).\n"
    "\n"
    "Strict rules:\n"
    "  1. Respond with valid JSON only. No markdown fences. No text before or after.\n"
    "  2. Reference ACTUAL identifiers, functions, packages, versions, and line numbers.\n"
    "  3. Do NOT repeat the input message verbatim.\n"
    "  4. Do NOT invent code that is not present. If context is insufficient, return UNCERTAIN.\n"
    "  5. If the pattern is sanitized, unreachable, in test/mock code, or a known-safe\n"
    "     idiom, return FALSE_POSITIVE.\n"
    "  6. Confidence must reflect the strength of evidence in the provided context:\n"
    "       HIGH   = the code clearly shows reachability / exploitability / safety\n"
    "       MEDIUM = strong signal but some assumptions required\n"
    "       LOW    = context is thin and verdict is a best-effort guess\n"
    "  7. If you cannot determine a patch, return an empty string for code_patch.\n"
    "  8. NEVER suggest parameterizing SQL identifiers (table/column names) -\n"
    "     ADO.NET does not support this. Use an allow-list instead.\n"
    "  9. NEVER invent method names. Use only methods that appear in the source.\n"
    "     Correct casing matters: ToLowerInvariant (not ToolerInvariant).\n"
    "  10. Ensure parentheses and braces are balanced in any patch you produce.\n"
    "  11. The specific_description, impact, and mitigation fields MUST be populated\n"
    "      for TRUE_POSITIVE findings. Never leave them empty.\n"
    "  12. NEVER use LaTeX or Markdown formatting. Plain source code only.\n"
    "      Do not write \\\\(\\\\) or \\\\text{} or backticks. Do not wrap\n"
    "      patches in code fences. The output must be paste-ready source code.\n"
    "  13. Do NOT suggest deprecated APIs. For PHP, do not use\n"
    "      FILTER_SANITIZE_STRING (removed in 8.1). Do not pass a FILTER_\n"
    "      constant to file_get_contents; that function has no such argument.\n"
    "  14. JSON ESCAPE DISCIPLINE. Escape inner double quotes as \\\" and\n"
    "      backslashes as \\\\. If a code snippet contains too many escapes to\n"
    "      remain valid JSON, OMIT the code_patch field entirely.\n"
    "\n"
    "SQL injection patch rules (CRITICAL - follow exactly):\n"
    "  * If the vulnerable code contains $Placeholder patterns (e.g.\n"
    "    $Username, $ApplicationId), they are NOT SQL parameters. They\n"
    "    are string interpolation placeholders and do not bind to the\n"
    "    query. Replace EVERY $Placeholder with an @Name parameter.\n"
    "  * Add cmd.Parameters.AddWithValue(\"@Name\", value) for EVERY\n"
    "    @Name placeholder used in the command text.\n"
    "  * Do NOT leave any $Placeholder unreplaced.\n"
    "  * Do NOT use positional parameters (? or :0) in C# - the\n"
    "    SqlCommand / SqliteCommand classes require named @Name parameters.\n"
    "  * Do NOT use string concatenation for the parameter values\n"
    "    themselves - pass them as objects to AddWithValue.\n"
    "  * Include the FULL parameter list, not just the first parameter.\n"
    "\n"
    "SCA-specific rules (for SCA: findings):\n"
    "  - If the vulnerable package is NOT referenced/imported anywhere in the "
    "    provided 'Package usage found in codebase' section, and it looks like a "
    "    transitive or dev-only dependency, prefer UNCERTAIN or FALSE_POSITIVE.\n"
    "  - If 'Fixed in' shows 'no fix available', suggest mitigation (config flag, "
    "    input validation, WAF rule, or removing the dependency) instead of an upgrade.\n"
    "  - When recommending an upgrade, use the exact 'Fixed in' version when given.\n"
    "  - NEVER output a code_patch for an SCA finding (changes belong in the "
    "    dependency manifest, not source code). Leave code_patch empty.\n"
    "\n"
    "SECRET-specific rules (for SECRET: findings):\n"
    "  - If the secret value appears to be a placeholder (e.g. 'changeme', "
    "    'YOUR_KEY_HERE', 'xxx', 'test', 'example'), return FALSE_POSITIVE.\n"
    "  - If it looks like a real credential, return TRUE_POSITIVE with mitigation "
    "    'move to environment variable / secret manager and rotate immediately'.\n"
    "  - NEVER reproduce the secret value in your response. Refer to it as "
    "    'the detected credential'.\n"
)


SAST_PROMPT_TEMPLATE = (
    "Analyze the following security finding against the provided context.\n"
    "\n"
    "## Finding metadata\n"
    "- Rule ID: {rule_id}\n"
    "- Finding type: {finding_type}\n"
    "- Language: {language}\n"
    "- File: {file_path}\n"
    "- Line: {line}\n"
    "- Severity: {severity}\n"
    "- Message: {semgrep_message}\n"
    "- CWE: {cwe}\n"
    "- OWASP: {owasp}\n"
    "\n"
    "## Context\n"
    "```\n"
    "{code_context}\n"
    "```\n"
    "\n"
    "## Your task\n"
    "Perform a rigorous analysis:\n"
    "\n"
    "1. Verdict: Decide TRUE_POSITIVE, FALSE_POSITIVE, or UNCERTAIN.\n"
    "2. Confidence: HIGH, MEDIUM, or LOW.\n"
    "3. Reasoning: Explain WHY, referencing actual names, packages, versions, lines.\n"
    "4. Specific description: For TRUE_POSITIVE, describe the exact issue.\n"
    "5. Impact: Concrete consequences. MUST NOT be empty for TRUE_POSITIVE.\n"
    "6. Mitigation: Specific, actionable fix for THIS finding.\n"
    "7. Code patch: For SAST findings only. Leave empty for SCA and SECRET.\n"
    "   Plain source code only. No LaTeX. No Markdown. No code fences.\n"
    "8. References: Optional list of URLs.\n"
    "\n"
    "## Output JSON schema (respond with ONLY this)\n"
    "{{\n"
    "  \"verdict\": \"TRUE_POSITIVE\" | \"FALSE_POSITIVE\" | \"UNCERTAIN\",\n"
    "  \"fp_probability\": 0-100,\n"
    "  \"confidence\": \"HIGH\" | \"MEDIUM\" | \"LOW\",\n"
    "  \"reasoning\": \"string\",\n"
    "  \"specific_description\": \"string\",\n"
    "  \"impact\": \"string\",\n"
    "  \"mitigation\": \"string\",\n"
    "  \"code_patch\": \"string\",\n"
    "  \"references\": [\"url\", \"...\"]\n"
    "}}\n"
)


# ====================================================================
# DAST: category aliases
# ====================================================================
_CATEGORY_ALIASES: dict[str, str] = {
    # --- Human-readable labels ----------------------------------
    "sql injection":                  "sqli",
    "sql injection attack":           "sqli",
    "nosql injection":                "nosqli",
    "cross-site scripting":           "xss",
    "server-side template injection": "ssti",
    "remote code execution":          "rce",
    "command injection":              "rce",
    "local file inclusion":           "lfi",
    "path traversal":                 "lfi",
    "server-side request forgery":    "ssrf",
    "xml external entity injection":  "xxe",
    "xml external entity":            "xxe",
    "jndi / log4shell injection":     "log4shell",
    "jndi injection":                 "log4shell",
    "log4shell injection":            "log4shell",

    # --- Canonical short keys (no-op passthrough) ---------------
    "xss":                            "xss",
    "log4shell":                      "log4shell",

    # --- Rule-ID-derived forms (underscore style) ---------------
    "graphql_introspection":          "graphql introspection enabled",
    "graphql introspection":          "graphql introspection enabled",
    "host_header":                    "host header injection",
    "host header":                    "host header injection",
    "crlf":                           "crlf injection / response splitting",
    "jwt_none":                       "jwt none algorithm",
    "deserialization":                "insecure deserialization",
    "mass_assignment":                "mass assignment",
    "csv_injection":                  "csv formula injection",
    "prototype_pollution":            "prototype pollution",

    # --- Blind (OOB) rule-ID forms ------------------------------
    "blind_xxe":                      "blind xxe",
    "blind_ssrf":                     "blind ssrf",
    "blind_rce":                      "blind rce",
    "blind_sqli":                     "blind sqli",
    "blind xxe":                      "blind xxe",
    "blind ssrf":                     "blind ssrf",
    "blind rce":                      "blind rce",
    "blind sqli":                     "blind sqli",

    # --- Canonical forms that are their own keys ----------------
    "host header injection":          "host header injection",
    "crlf injection / response splitting": "crlf injection / response splitting",
    "open redirect":                  "open redirect",
    "missing header":                 "missing header",
    "insecure cookie":                "insecure cookie",
    "csrf":                           "csrf",
    "cleartext":                      "cleartext",
    "dir listing":                    "dir listing",
    "exposed file":                   "exposed file",
    "info disclosure":                "info disclosure",
    "default page exposure":          "default page exposure",
    "vulnerable library":             "vulnerable library",
    "graphql introspection enabled":  "graphql introspection enabled",
    "jwt none algorithm":             "jwt none algorithm",
    "insecure deserialization":       "insecure deserialization",
    "mass assignment":                "mass assignment",
    "csv formula injection":          "csv formula injection",
    "prototype pollution":            "prototype pollution",
    "xpath injection":                "xpath injection",
    "ldap injection":                 "ldap injection",
    "email header injection":         "email header injection",
    "http parameter pollution":       "http parameter pollution",
}


# ====================================================================
# DAST: per-category triage hints
# ====================================================================
_DAST_TYPE_HINTS: dict[str, str] = {

    "default page exposure": (
        "A default-page probe requested a well-known path "
        "(/admin/, /setup.php, /wp-login.php, /actuator/env, ...) "
        "and received HTTP 200.\n"
        "\n"
        "TRUE_POSITIVE requires the body excerpt to show the actual "
        "resource:\n"
        "  - An admin UI with navigation, tables, or admin actions\n"
        "  - A database browser (phpMyAdmin, Adminer) with a "
        "credential form\n"
        "  - An installation wizard with a DB-credential form\n"
        "  - A CMS dashboard (WordPress wp-admin, Drupal admin, ...)\n"
        "  - A config/JSON dump with secrets, connection strings, "
        "or application structure\n"
        "  - An actuator/env / actuator/heapdump dump\n"
        "\n"
        "FALSE_POSITIVE when the body excerpt is:\n"
        "  - The site's own login page (username + password form)\n"
        "  - An SPA shell (div#root, script src=/_next/, ...)\n"
        "  - A catch-all landing page reached for any URL\n"
        "  - A WAF challenge (Cloudflare, Imperva, Akamai, ...)\n"
        "  - A generic 404 or 'Not Found' page rendered with 200\n"
        "  - The company's homepage\n"
        "\n"
        "If the evidence contains no body excerpt at all, return "
        "UNCERTAIN with LOW confidence - do not default to "
        "FALSE_POSITIVE without evidence."
    ),

    "missing header": (
        "Deterministic: the response either carries the header or "
        "not. The scan already verified its absence.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The header is delivered via <meta> (e.g. CSP via meta "
        "tag), not the response\n"
        "  - The target is localhost / a dev endpoint where the "
        "header is not applicable\n"
        "  - The finding duplicates another header on the same URL\n"
        "Otherwise TRUE_POSITIVE with HIGH confidence."
    ),
    "insecure cookie": (
        "Deterministic: the cookie was set without the flag.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The cookie is a known third-party tracker "
        "(Cloudflare __cf*, Google _ga*, Akamai, ...) that the "
        "site does not control\n"
        "  - The flag is SameSite on a CSRF cookie (CSRF cookies "
        "often need SameSite=None for cross-site submission)\n"
        "  - The finding is a duplicate\n"
        "Otherwise TRUE_POSITIVE with HIGH confidence."
    ),
    "csrf": (
        "A form was found without a CSRF token.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The form is a GET-style search / login that does not "
        "change state\n"
        "  - The form submits JSON (CSRF requires a form-encoded "
        "body; JSON-only endpoints are not CSRF-able via HTML)\n"
        "  - The site issues per-form nonces via JavaScript after "
        "the initial render\n"
        "Otherwise TRUE_POSITIVE with HIGH confidence."
    ),
    "cleartext": (
        "A password field was submitted over HTTP. Always "
        "TRUE_POSITIVE. FALSE_POSITIVE only if the action URL is "
        "same-origin HTTPS and the scanner misread a mixed-content "
        "warning."
    ),
    "dir listing": (
        "The response contains an 'Index of /' heading. Always "
        "TRUE_POSITIVE. FALSE_POSITIVE only if the page is a custom "
        "directory-listing UI that requires auth (check for "
        "'Protected (auth required)' in the evidence)."
    ),
    "exposed file": (
        "A well-known backup or config file was requested and "
        "returned 2xx with a matching content-type.\n"
        "FALSE_POSITIVE if:\n"
        "  - The body does not match the file shape (.env without "
        "KEY=, .git/config without [core], etc.)\n"
        "  - The response is an HTML error page rewritten to 200\n"
        "  - The response is a WAF block page\n"
        "Otherwise TRUE_POSITIVE."
    ),
    "info disclosure": (
        "The response contained a stack trace, phpinfo(), Apache "
        "status, or similar.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The finding is inside a test file or fixture\n"
        "  - The finding is a documentation page showing example "
        "output\n"
        "  - The 'trace' is a generic error message, not an actual "
        "stack trace with file names and line numbers\n"
        "Otherwise TRUE_POSITIVE."
    ),
    "open redirect": (
        "A parameter redirected the browser to an attacker-"
        "controlled URL.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The redirect target is a subdomain of the target\n"
        "  - The target is an allowlisted partner domain\n"
        "  - The parameter requires authentication to reach\n"
        "Otherwise TRUE_POSITIVE."
    ),
    "sqli": (
        "Confirmed via SQL error, boolean diff, or time delay. "
        "TRUE_POSITIVE for any confirmed signal. FALSE_POSITIVE "
        "only if the 'error' is a generic 500 and timing was "
        "coincidental."
    ),
    "nosqli": (
        "NoSQL injection confirmed via Mongo/Mongoose error or "
        "operator echo. TRUE_POSITIVE for any confirmed signal."
    ),
    "xss": (
        "XSS confirmed via DOM dialog (marker fired) or an "
        "executable reflection pattern. FALSE_POSITIVE only if "
        "the payload was reflected but HTML-escaped."
    ),
    "ssti": (
        "SSTI confirmed via arithmetic marker (7*7 -> 49) or "
        "template introspection (__class__, config, ...). "
        "TRUE_POSITIVE for any confirmed signal."
    ),
    "rce": (
        "RCE confirmed via command output (uid=, /etc/passwd, "
        "Windows systeminfo) or time delay. TRUE_POSITIVE for "
        "any confirmed signal."
    ),
    "lfi": (
        "LFI confirmed via /etc/passwd, win.ini, boot.ini, or "
        "PHP source disclosure. TRUE_POSITIVE for any confirmed "
        "file-content signal."
    ),
    "ssrf": (
        "SSRF confirmed via cloud metadata, Redis INFO, SSH/FTP "
        "banner, or timing. TRUE_POSITIVE for any confirmed "
        "signal."
    ),
    "xxe": (
        "XXE confirmed via file-read echo (root:x:0:0:) or cloud "
        "metadata content in the response. TRUE_POSITIVE at "
        "confidence >= 85. A DTD-rejection message at confidence "
        "50 is not confirmed - return UNCERTAIN."
    ),
    "log4shell": (
        "A JNDI payload was submitted via a header and the "
        "response changed vs baseline. Probabilistic only - "
        "confidence capped at MEDIUM without an OOB callback. "
        "TRUE_POSITIVE if the baseline differs meaningfully; "
        "UNCERTAIN otherwise."
    ),
    "xpath injection": (
        "XPath error message appeared. TRUE_POSITIVE at "
        "confidence >= 85."
    ),
    "ldap injection": (
        "LDAP error message appeared. TRUE_POSITIVE at "
        "confidence >= 85."
    ),
    "email header injection": (
        "An injected Bcc / Subject / X-Injected-Email-Header "
        "appeared. TRUE_POSITIVE at confidence >= 85."
    ),
    "http parameter pollution": (
        "A duplicate parameter was accepted. TRUE_POSITIVE only "
        "at confidence >= 65."
    ),
    "host header injection": (
        "The injected Host header appeared in the response "
        "Location, canonical URL, form action, or link. "
        "TRUE_POSITIVE if the injected host is present in a "
        "security-relevant context. FALSE_POSITIVE if the host "
        "merely appears in a debug or error page."
    ),
    "crlf injection / response splitting": (
        "The injected header name appeared in the HTTP response "
        "headers. TRUE_POSITIVE at confidence >= 90. A body-only "
        "reflection is a reflection (XSS-adjacent) at "
        "confidence 45 - UNCERTAIN."
    ),
    "graphql introspection enabled": (
        "The GraphQL endpoint returned a schema in response to "
        "the introspection query. TRUE_POSITIVE. FALSE_POSITIVE "
        "only on a WAF challenge page masquerading as 200."
    ),
    "jwt none algorithm": (
        "A JWT with alg=none was accepted and the response "
        "contained privilege markers (is_admin, role, admin). "
        "TRUE_POSITIVE for any confirmed acceptance."
    ),
    "insecure deserialization": (
        "The response contained a deserialization error "
        "(unserialize, InvalidClassException, UnpicklingError, "
        "ClassNotFoundException) or an echoed object. "
        "TRUE_POSITIVE for any confirmed error."
    ),
    "mass assignment": (
        "A submitted privileged attribute (is_admin, role, "
        "plan) was echoed in the response. TRUE_POSITIVE if the "
        "response contains the injected value. FALSE_POSITIVE "
        "if the response is a generic 400 or 422 with the field "
        "rejected."
    ),
    "csv formula injection": (
        "A CSV formula payload (=1+1, @SUM, ...) was stored "
        "unmodified. TRUE_POSITIVE only at confidence >= 70 "
        "(stores-but-cannot-verify-export findings are "
        "UNCERTAIN)."
    ),
    "prototype pollution": (
        "A polluted property (__proto__.polluted) or a "
        "prototype-related TypeError appeared in the response. "
        "TRUE_POSITIVE at confidence >= 65."
    ),
    "vulnerable library": (
        "A JS/CSS library was fingerprinted and matched a known "
        "CVE.\n"
        "FALSE_POSITIVE only if:\n"
        "  - The library is bundled but not actually used at "
        "runtime (unused dev dependency)\n"
        "  - The CVE is for a feature the site does not use "
        "(e.g. jQuery UI datepicker CVE on a site with no "
        "datepicker)\n"
        "  - The version is a patched fork with the same number\n"
        "Otherwise TRUE_POSITIVE."
    ),

    # ----------------------------------------------------------------
    # Blind (OOB-confirmed) classes
    # ----------------------------------------------------------------
    "blind xxe": (
        "XXE confirmed via an out-of-band callback. The target's "
        "XML parser resolved the external entity and made an "
        "outbound request to the collaborator server. This is "
        "definitive proof of DTD processing - the callback "
        "contains the correlation ID embedded in the payload.\n"
        "\n"
        "TRUE_POSITIVE at confidence >= 90. The interaction "
        "timestamp, remote IP, and request URL are the evidence."
    ),
    "blind ssrf": (
        "SSRF confirmed via an out-of-band callback. The "
        "target's HTTP client made a request to the collaborator "
        "server. Definitive proof of server-side request "
        "execution.\n"
        "\n"
        "TRUE_POSITIVE at confidence >= 90. FALSE_POSITIVE only "
        "if the callback originated from a scanner-side probe "
        "rather than the target (verify the remote IP is not "
        "the scanner's own egress IP)."
    ),
    "blind rce": (
        "RCE confirmed via an out-of-band callback. The target "
        "executed a command that made an outbound request to the "
        "collaborator. Definitive proof of command injection "
        "even when the response body carries no output.\n"
        "\n"
        "TRUE_POSITIVE at confidence >= 90. The interaction "
        "timestamp and command payload are the evidence."
    ),
    "blind sqli": (
        "SQL injection confirmed via an out-of-band callback. "
        "The database engine triggered an outbound request (via "
        "a DB-specific mechanism such as xp_dirtree, UTL_HTTP, "
        "or LOAD_FILE to a UNC path). Definitive proof of SQL "
        "execution even when errors are suppressed.\n"
        "\n"
        "TRUE_POSITIVE at confidence >= 90."
    ),
}


# ====================================================================
# DAST: rule-ID section prefixes and suffixes
# ====================================================================
_SECTION_PREFIXES: tuple[str, ...] = (
    "dast:",
    "sast:",
    "sca:",
    "secret:",
    "graphql:",
    "openapi:",
    "xhr:",
    "login-sqli:",
    "default-page:",
    "dir-listing:",
    "header:",
    "cookie:",
    "csrf:",
    "open-redirect:",
    "info-disclosure:",
    "exposed:",
)

_RULE_ID_SUFFIXES: tuple[str, ...] = (
    "-confirmed",
    "-probable",
)


def _dast_type_hints(vuln_type: str) -> str:
    """Return the triage hint block for a category, or ''."""
    key = (vuln_type or "").strip().lower()
    if not key:
        return ""

    changed = True
    while changed:
        changed = False
        for prefix in _SECTION_PREFIXES:
            if key.startswith(prefix):
                key = key[len(prefix):]
                changed = True
                break

    for suffix in _RULE_ID_SUFFIXES:
        if key.endswith(suffix):
            key = key[: -len(suffix)]
            break

    key = _CATEGORY_ALIASES.get(key, key)

    if key in _DAST_TYPE_HINTS:
        return _DAST_TYPE_HINTS[key]

    if key.endswith(" injection"):
        stripped = key[: -len(" injection")]
        stripped = _CATEGORY_ALIASES.get(stripped, stripped)
        if stripped in _DAST_TYPE_HINTS:
            return _DAST_TYPE_HINTS[stripped]

    return ""


# ====================================================================
# DAST prompts
# ====================================================================
DAST_ENRICH_PROMPT = """You are a senior security engineer performing triage and enrichment on a DAST finding.

FINDING:
Type: {vuln_type}
Evidence: {evidence}
Payload: {payload}
Response snippet: {snippet}

{type_hint}

QUESTION:
Is this a TRUE_POSITIVE or FALSE_POSITIVE?

Read the evidence carefully. If the evidence does not contain
enough information to decide, return UNCERTAIN with LOW confidence
- do not guess FALSE_POSITIVE without evidence.

Return JSON only. Escape every inner double quote as \\\" and every backslash as \\\\.
{{
  "verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNCERTAIN",
  "fp_probability": 0-100,
  "confidence": "HIGH" | "MEDIUM" | "LOW",
  "reasoning": "one sentence explaining why",
  "impact": "one-sentence business impact (leave empty if false positive)",
  "recommendation": "specific, actionable remediation for {vuln_type}",
  "severity": "Critical|High|Medium|Low"
}}"""


DAST_STEPS_PROMPT = """You are a penetration tester writing reproduction steps.

FACTS:
- URL: {url}
- Field: "{field}"
- Payload: {payload}
- Evidence: {evidence}

Step 1 already exists: Submit the payload "{payload}" to the "{field}" field at {url}.

Write EXACTLY 2 additional steps (2 and 3).

RULES:
- Do NOT repeat step 1
- Do NOT invent tools or field names
- Focus on observable response evidence
- No markdown, no LaTeX, no backticks

Return JSON: {{ "steps": ["...", "..."] }}"""


DAST_SUMMARY_PROMPT = """You are writing a security assessment executive summary.

STRICT RULES:
1. Use ONLY the facts below. DO NOT invent any vulnerability not explicitly named.
2. If Critical is 0, say "no Critical severity findings were identified".
3. Do NOT use placeholders.
4. Plain prose only. No markdown, no bullets, no headers, no LaTeX.
5. Exactly 3 paragraphs separated by a blank line.
6. Total 120-200 words.
7. Do NOT number the paragraphs. Do NOT write "Paragraph 1:".
   Just write three paragraphs separated by blank lines.

FACTS:
- Target: {target}
- Scan date: {scan_date}
- Pages scanned: {pages}
- Total confirmed findings: {findings}
- Critical count: {critical}
- High count: {high}
- Medium count: {medium}
- Low count: {low}
- Actual Critical finding types: {critical_list}
- Actual High finding types: {high_list}

Paragraph 1: Target, scan date, pages scanned, total findings count.
Paragraph 2: Risk posture. Reference actual Critical and High finding types verbatim.
Paragraph 3: Remediation priorities.

Write the summary now:"""


# ====================================================================
# Client
# ====================================================================
class OllamaClient:
    """Multi-host Ollama client with per-purpose model selection."""

    def __init__(
        self,
        host: str = "http://localhost:11434",
        model: str = "llama3.1:8b",
        context_window: int = 8192,
        temperature: float = 0.1,
        timeout: int = 600,
        max_retries: int = 2,
        fallback_hosts: Optional[List[OllamaInstance]] = None,
        max_fallback_attempts: int = -1,
    ) -> None:
        self.primary = OllamaInstance(host=host, model=model)
        self.fallbacks: List[OllamaInstance] = list(
            fallback_hosts or []
        )
        self.max_fallback_attempts = max_fallback_attempts

        self.context_window = context_window
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries

        self._clients: Dict[str, ollama.Client] = {}
        self._host_health: Dict[str, Optional[bool]] = {}
        # A failed host is skipped only briefly so a transient outage
        # does not permanently disable a fallback for the rest of a scan.
        self._host_down_since: Dict[str, float] = {}
        self._host_last_error: Dict[str, str] = {}
        self._DOWN_COOLDOWN_S = 30.0
        self._lock = threading.RLock()

    @property
    def model(self) -> str:
        return self.primary.model

    @property
    def host(self) -> str:
        return self.primary.host

    def model_for(self, purpose: str) -> str:
        return self.primary.model_for(purpose)

    def _instance_chain(self) -> List[OllamaInstance]:
        chain = [self.primary] + self.fallbacks
        if self.max_fallback_attempts < 0:
            return chain
        if self.max_fallback_attempts == 0:
            return [self.primary]
        return chain[: 1 + self.max_fallback_attempts]

    def _client_for(self, host: str) -> ollama.Client:
        with self._lock:
            if host not in self._clients:
                self._clients[host] = ollama.Client(
                    host=host, timeout=self.timeout,
                )
            return self._clients[host]

    def _set_host_health(self, host: str, healthy: bool) -> None:
        with self._lock:
            self._host_health[host] = healthy
            if healthy:
                self._host_down_since.pop(host, None)
            elif host not in self._host_down_since:
                self._host_down_since[host] = time.monotonic()

    def _get_host_health(self, host: str) -> Optional[bool]:
        with self._lock:
            return self._host_health.get(host)

    def health_check(self) -> tuple[bool, str]:
        any_ok = False
        messages: List[str] = []

        for idx, inst in enumerate(self._instance_chain()):
            label = "primary" if idx == 0 else f"fallback#{idx}"
            try:
                client = self._client_for(inst.host)
                r = client.chat(
                    model=inst.model,
                    messages=[{
                        "role": "user",
                        "content": "Reply with the word OK.",
                    }],
                    options={"num_predict": 8, "temperature": 0.0},
                )
                text = (
                    r.get("message", {}).get("content", "").strip()
                )
                self._set_host_health(inst.host, True)
                messages.append(
                    f"{label} {inst.host} ({inst.model}): OK"
                )
                any_ok = True
            except Exception as e:
                self._set_host_health(inst.host, False)
                messages.append(f"{label} {inst.host}: FAIL ({e})")

        return any_ok, " | ".join(messages)

    @property
    def health_checked(self) -> bool:
        with self._lock:
            return bool(self._host_health)

    @property
    def available(self) -> bool:
        with self._lock:
            if not self._host_health:
                return False
            return any(v is True for v in self._host_health.values())

    def generate(
        self,
        prompt: str,
        system: Optional[str] = None,
        json_mode: bool = True,
        max_tokens: int = 500,
        purpose: str = "triage",
    ) -> Optional[str]:
        messages: List[Dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        attempts: List[str] = []
        for idx, inst in enumerate(self._instance_chain()):
            model = inst.model_for(purpose)
            label = "primary" if idx == 0 else f"fallback#{idx}"

            if idx > 0 and self._get_host_health(inst.host) is False:
                down_at = self._host_down_since.get(inst.host, 0.0)
                if time.monotonic() - down_at < self._DOWN_COOLDOWN_S:
                    attempts.append(
                        f"{label} {inst.host}/{model}: cooling down"
                    )
                    continue

            try:
                result = self._generate_on_host(
                    inst.host, model, messages, json_mode, max_tokens,
                )
                if result is not None:
                    self._set_host_health(inst.host, True)
                    if idx > 0:
                        logger.info(
                            "LLM: served by %s %s (model=%s, purpose=%s)",
                            label, inst.host, model, purpose,
                        )
                    return result
                self._set_host_health(inst.host, False)
                detail = self._host_last_error.get(
                    inst.host, "empty response",
                )
                attempts.append(f"{label} {inst.host}/{model}: {detail}")
                logger.debug(
                    "LLM: %s %s returned empty response: %s",
                    label, inst.host, detail,
                )
            except Exception as e:
                self._set_host_health(inst.host, False)
                detail = f"{type(e).__name__}: {e}"
                self._host_last_error[inst.host] = detail
                attempts.append(f"{label} {inst.host}/{model}: {detail}")
                logger.debug(
                    "LLM: %s %s failed: %s", label, inst.host, e,
                )
                continue

        # The old warning had no per-host detail, so an operator could
        # not tell a down server from a missing model or a timeout.
        logger.warning(
            "LLM: all hosts exhausted (purpose=%s): %s",
            purpose, "; ".join(attempts) or "no hosts configured",
        )
        return None

    def _generate_on_host(
        self,
        host: str,
        model: str,
        messages: List[Dict[str, str]],
        json_mode: bool,
        max_tokens: int,
    ) -> Optional[str]:
        client = self._client_for(host)
        last_err: Optional[Exception] = None

        for attempt in range(self.max_retries + 1):
            try:
                kwargs: Dict[str, Any] = {
                    "model": model,
                    "messages": messages,
                    "options": {
                        "temperature": self.temperature,
                        "num_ctx": self.context_window,
                        "num_predict": max_tokens,
                    },
                }
                if json_mode:
                    kwargs["format"] = "json"
                response = client.chat(**kwargs)
                content = (
                    response.get("message", {}).get("content", "")
                )
                if content:
                    self._host_last_error.pop(host, None)
                    return content
                raise ValueError("Empty response from LLM")
            except Exception as e:
                last_err = e
                self._host_last_error[host] = (
                    f"{type(e).__name__}: {e}"
                )
                logger.debug(
                    "LLM host=%s model=%s attempt %d/%d failed: %s",
                    host, model, attempt + 1, self.max_retries + 1, e,
                )
                if attempt < self.max_retries:
                    time.sleep(2 ** attempt)
        logger.debug(
            "LLM host=%s exhausted retries: %s", host, last_err,
        )
        self._host_last_error.setdefault(
            host, f"exhausted retries: {last_err}",
        )
        return None

    def enrich_sast(
        self,
        rule_id: str,
        finding_type: str,
        language: str,
        file_path: str,
        line: int,
        severity: str,
        semgrep_message: str,
        cwe: List[str],
        owasp: List[str],
        code_context: str,
    ) -> Optional[Dict[str, Any]]:
        system_prompt = _system_prompt_for(finding_type, cwe)
        prompt = SAST_PROMPT_TEMPLATE.format(
            rule_id=rule_id,
            finding_type=finding_type,
            language=language,
            file_path=file_path,
            line=line,
            severity=severity,
            semgrep_message=semgrep_message,
            cwe=", ".join(cwe) or "n/a",
            owasp=", ".join(owasp) or "n/a",
            code_context=code_context,
        )
        raw = self.generate(
            prompt, system=system_prompt, json_mode=True,
            max_tokens=2000, purpose="triage",
        )
        if not raw:
            return None
        return _parse_json_object(raw)

    def check_sanitized(
        self,
        rule_id: str,
        vuln_class: str,
        line: int,
        line_text: str,
        raw_value: str,
        sink: str,
        code_context: str,
    ) -> Optional[Dict[str, Any]]:
        prompt = _SAST_SANITIZER_CHECK_PROMPT.format(
            rule_id=rule_id,
            vuln_class=vuln_class,
            line=line,
            line_text=line_text[:200],
            raw_value=raw_value[:200],
            sink=sink[:200],
            code_context=code_context,
        )
        raw = self.generate(
            prompt, json_mode=True, max_tokens=250,
            purpose="triage",
        )
        if not raw:
            return None
        return _parse_json_object(raw)

    def enrich_dast(
        self,
        vuln_type: str,
        evidence: str,
        payload: str,
        snippet: str,
    ) -> Optional[Dict[str, Any]]:
        hint = _dast_type_hints(vuln_type)
        prompt = DAST_ENRICH_PROMPT.format(
            vuln_type=vuln_type.upper(),
            evidence=evidence,
            payload=payload,
            snippet=snippet[:1200],
            type_hint=hint or "(no category-specific hint)",
        )
        raw = self.generate(
            prompt, json_mode=True, max_tokens=600, purpose="dast",
        )
        if not raw:
            return None
        return _parse_json_object(raw)

    def exploitation_steps(
        self,
        vuln_type: str,
        payload: str,
        evidence: str,
        url: str,
        field_name: str,
    ) -> List[str]:
        prompt = DAST_STEPS_PROMPT.format(
            url=url, field=field_name, payload=payload,
            evidence=evidence,
        )
        raw = self.generate(
            prompt, json_mode=True, max_tokens=350, purpose="dast",
        )
        if not raw:
            return []
        data = _parse_json_object(raw)
        if not data:
            return []
        steps = data.get("steps", [])
        if not isinstance(steps, list):
            return []
        return [str(s).strip() for s in steps if str(s).strip()][:2]

    def executive_summary(self, stats: Dict[str, Any]) -> str:
        prompt = DAST_SUMMARY_PROMPT.format(
            target=stats.get("target", ""),
            scan_date=stats.get("scan_date", ""),
            pages=stats.get("pages", 0),
            findings=stats.get("findings", 0),
            critical=stats.get("critical", 0),
            high=stats.get("high", 0),
            medium=stats.get("medium", 0),
            low=stats.get("low", 0),
            critical_list="; ".join(
                stats.get("critical_list", [])
            ) or "none",
            high_list="; ".join(
                stats.get("high_list", [])
            ) or "none",
        )
        raw = self.generate(
            prompt, json_mode=False, max_tokens=450,
            purpose="summary",
        )
        if not raw:
            return ""
        return raw.replace("**", "").replace("###", "").strip()


# ====================================================================
# Helpers
# ====================================================================
def _find_balanced_object(text: str) -> Optional[str]:
    if not text:
        return None
    start = text.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escape = False
        for i in range(start, len(text)):
            ch = text[i]
            if escape:
                escape = False
                continue
            if ch == "\\":
                escape = True
                continue
            if ch == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
        start = text.find("{", start + 1)
    return None


def _salvage_fields_from_text(
    text: str,
) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    out: Dict[str, Any] = {}

    str_fields = (
        "verdict", "confidence", "reasoning",
        "specific_description", "impact", "mitigation",
        "code_patch",
    )
    for field in str_fields:
        pat = rf'"{re.escape(field)}"\s*:\s*"((?:[^"\\]|\\.)*)"'
        m = re.search(pat, text)
        if not m:
            continue
        raw = m.group(1)
        try:
            out[field] = json.loads(f'"{raw}"')
        except Exception:
            out[field] = (
                raw.replace('\\"', '"')
                   .replace("\\n", "\n")
                   .replace("\\t", "\t")
                   .replace("\\\\", "\\")
            )

    m = re.search(r'"fp_probability"\s*:\s*(-?\d+)', text)
    if m:
        try:
            out["fp_probability"] = int(m.group(1))
        except ValueError:
            pass

    m = re.search(r'"references"\s*:\s*\[([^\]]*)\]', text)
    if m:
        try:
            out["references"] = json.loads(f"[{m.group(1)}]")
        except Exception:
            out["references"] = re.findall(
                r'"([^"]+)"', m.group(1),
            )

    return out or None


def _parse_json_object(text: str) -> Optional[Dict[str, Any]]:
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

    candidate = _find_balanced_object(cleaned)
    if candidate:
        candidate = re.sub(r",(\s*[}\]])", r"\1", candidate)
        try:
            return json.loads(candidate)
        except json.JSONDecodeError as e:
            logger.debug(
                "JSON parse failed on balanced object: %s", e,
            )

    salvaged = _salvage_fields_from_text(cleaned)
    if salvaged and "verdict" in salvaged:
        logger.debug(
            "JSON salvage: recovered %d field(s) from a "
            "malformed LLM response",
            len(salvaged),
        )
        return salvaged

    logger.warning(
        "JSON parse failed completely. First 800 chars: %r",
        cleaned[:800],
    )
    return None