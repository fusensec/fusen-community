"""Reject hallucinated or malformed LLM-generated code patches.

Direct port of the ``validate_patch`` logic from the original SAST
tool, extended with PHP-specific checks discovered in production
runs.

Every pattern here was added because a specific hallucination was
observed in production. Do not remove entries without evidence.

Rejection categories
--------------------
* HTML entities             - ``&quot;``, ``&amp;``
* LaTeX markers             - ``\\(``, ``\\text{}``, escaped
                              punctuation, escaped parenthesis
* Markdown code fences      - ```` ``` ````, escaped backticks
* SQL identifier abuse      - parameterizing table names (ADO.NET)
* Hallucinated method names - ``ToolerInvariant``, etc.
* Deprecated / fake APIs    - ``FILTER_SANITIZE_STRING``, misused
                              ``file_get_contents``
* Typo detection            - ``cmid.`` instead of ``cmd.``
* PHP sigil typos           - ``Suser`` instead of ``$user``,
                              ``S_GET`` instead of ``$_GET``
* Misspelled PHP functions  - ``prep_match`` instead of ``preg_match``,
                              ``htmlspecialchart`` instead of
                              ``htmlspecialchars``
* PHP structure defects     - ``include($x . 'php')`` missing dot,
                              ``$_GET[key]`` unquoted array key,
                              ``include('...$var...')`` single-quoted
                              non-interpolating string,
                              truncated closing tags like ``</code> de>``
* SQL patch still interpolating user input - the LLM sometimes "fixes"
                              SQLi by swapping ``$user`` for ``$_GET['u']``
                              inside the same vulnerable string literal
* Structural defects        - unbalanced parens/braces, empty body

The PHP-specific patterns only fire when the language hint is
``"php"`` or the patch content is detected as PHP by
``_detect_language``. This keeps C#, Python, Java, and JavaScript
patches from being rejected by rules meant for PHP.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple


# ====================================================================
# Universal rejection patterns
# ====================================================================
_INVALID_PATCH_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # ----------------------------------------------------------------
    # HTML entities
    # ----------------------------------------------------------------
    (re.compile(r"&quot;"), "HTML entity &quot; in patch"),
    (re.compile(r"&amp;"), "HTML entity &amp; in patch"),
    (re.compile(r"&lt;|&gt;"), "HTML entities in patch"),

    # ----------------------------------------------------------------
    # LaTeX artifacts
    # ----------------------------------------------------------------
    (re.compile(r"\\[a-zA-Z]+\{"),
     "LaTeX command in patch (LLM emitted LaTeX, not code)"),
    (re.compile(r"\\\(|\\\)|\\\[|\\\]"),
     "LaTeX math delimiter in patch"),
    (re.compile(r"\\text\{|\\texttt\{|\\verb\|"),
     "LaTeX text command in patch"),
    (re.compile(r"\\[*_#&%$~^]"),
     "LaTeX-escaped punctuation in patch"),
    (re.compile(r"\\\\\*|\\\\\$|\\\\_"),
     "Double-escaped LaTeX punctuation in patch"),
    (re.compile(r"\\[a-zA-Z]+\s*\{[^}]*$", re.MULTILINE),
     "Unclosed LaTeX command in patch"),
    # Escaped parentheses: match the two-character sequence ``\(``
    # or ``\)``. Do NOT remove the ``\\`` prefix - matching a bare
    # ``(`` or ``)`` would reject every patch. The negative
    # lookbehind excludes cases right after a quote, backtick, or
    # forward slash - that is where PHP/JS regex delimiters live.
    (re.compile(r"(?<![`'\"\/])\\\(|(?<![`'\"\/])\\\)"),
     "LaTeX-escaped parenthesis in patch"),

    # ----------------------------------------------------------------
    # Markdown artifacts
    # ----------------------------------------------------------------
    (re.compile(r"```"), "Markdown code fence in patch"),
    (re.compile(r"\\`"), "Markdown-escaped backtick in patch"),
    (re.compile(r"^\s*[-*]\s+[A-Z][a-z]+\s+[a-z]+", re.MULTILINE),
     "Markdown bullet list in patch"),

    # ----------------------------------------------------------------
    # SQL identifier parameterization (ADO.NET limitation)
    # ----------------------------------------------------------------
    (re.compile(r'AddWithValue\(\s*"@?[A-Za-z_]*TB_NAME"'),
     "Table name cannot be parameterized (ADO.NET limitation)"),
    (re.compile(r'AddWithValue\(\s*"@?[A-Za-z_]*_TB_NAME"'),
     "Table name cannot be parameterized (ADO.NET limitation)"),
    (re.compile(r"@[A-Z_]+_TB_NAME"),
     "Table name placeholder used as a SQL identifier"),
    (re.compile(r":\s*[A-Z_]+_TB_NAME"),
     "Table name placeholder used as a SQL identifier"),
    (re.compile(r'AddWithValue\([^,]+,\s*\('),
     "AddWithValue called with a subquery (invalid)"),

    # ----------------------------------------------------------------
    # Hallucinated method names
    # ----------------------------------------------------------------
    (re.compile(r"ToolerInvariant|TolowerInvariant|ToolwerInvariant",
                re.IGNORECASE),
     "Hallucinated method name (should be ToLowerInvariant)"),
    (re.compile(r"DateTime\.Unlock|DateTime\.UncNow|DateTime\.UnlockNow",
                re.IGNORECASE),
     "Hallucinated DateTime method"),
    (re.compile(r"IsAnon\s*\\n\s*nyomous"), "Broken word in patch"),
    (re.compile(r"this\._lock\.release\(\)"), "Hallucinated Java lock"),

    # ----------------------------------------------------------------
    # Truncated closing tags (observed in production)
    # The LLM sometimes emits "</code> de></p>" when it loses track
    # of its own output. This produces invalid HTML or PHP.
    # ----------------------------------------------------------------
    (re.compile(r"</code>\s+de>"),
     "Truncated closing tag: </code> de></p>"),

    # ----------------------------------------------------------------
    # Typo detection - identifier misspellings
    # ----------------------------------------------------------------
    (re.compile(r"\bcmid\."), "Typo: cmid should be cmd"),
    (re.compile(r"\bcnd\."), "Typo: cnd should be cmd"),
    (re.compile(r"\bSresult\b"), "Typo: Sresult should be $result"),
    (re.compile(r"\bSstmt\b"), "Typo: Sstmt should be $stmt"),

    # ----------------------------------------------------------------
    # PHP sigil typos - $var written as Svar (observed in production)
    #
    # The LLM replaces the leading ``$`` of a PHP variable with a
    # capital ``S``. This is a distinct typo class from the
    # ``S_GET`` misspelling: here the whole variable name is
    # mangled, e.g. ``Suser`` for ``$user``, ``Spass`` for ``$pass``.
    #
    # The word-boundary anchors prevent matching identifiers like
    # ``SomeUser`` or ``Statement`` that happen to contain a
    # matching substring.
    # ----------------------------------------------------------------
    (re.compile(
        r"\bS(?:user|pass|pwd|sql|stmt|conn|target|plugin|query|"
        r"result|response|row|mysqli|mysql|pdo)\b"
    ),
     "PHP sigil typo: $user written as Suser"),

    # ----------------------------------------------------------------
    # Deprecated / hallucinated PHP APIs
    # ----------------------------------------------------------------
    (re.compile(r"FILTER_SANITIZE_STRING"),
     "Deprecated FILTER_SANITIZE_STRING (removed in PHP 8.1)"),
    (re.compile(r"file_get_contents\([^,)]+,\s*FILTER_"),
     "file_get_contents does not accept a FILTER_ argument"),
    (re.compile(r"mysql_\w+\("),
     "Removed mysql_* API (use mysqli_* or PDO)"),

    # ----------------------------------------------------------------
    # Misspelled PHP superglobals (observed in production)
    # ----------------------------------------------------------------
    (re.compile(r"\bS_(GET|POST|REQUEST|SERVER|COOKIE|SESSION|FILES|ENV)\b"),
     "Misspelled PHP superglobal (S_GET should be $_GET)"),
    (re.compile(r"\bs_(GET|POST|REQUEST|SERVER|COOKIE|SESSION|FILES|ENV)\b"),
     "Misspelled PHP superglobal (s_GET should be $_GET)"),

    # ----------------------------------------------------------------
    # Misspelled PHP functions
    #
    # The htmlspecialchars pattern uses a negative lookahead so the
    # correct spelling (with trailing s) is not rejected. Do NOT
    # simplify to ``htmlspecialchars?`` - that was the original bug.
    # ----------------------------------------------------------------
    (re.compile(r"\bprep_match\b|\bpreg_math\b|\bpreg_mach\b"),
     "Misspelled preg_match"),
    (re.compile(r"\bhtmlspecialchart\b|\bhtmlspecialchar\b(?!s)"),
     "Misspelled htmlspecialchars"),
    (re.compile(r"\bhtml_special_chars\b"),
     "Misspelled htmlspecialchars (underscores)"),
    (re.compile(r"\bsanitize_(string|input)\b"),
     "Non-existent sanitize_* function"),

    # ----------------------------------------------------------------
    # PHP include/require missing extension dot
    # ----------------------------------------------------------------
    (re.compile(r"include\s*\(\s*\$[a-zA-Z_][\w]*\s*\.\s*'php'\s*\)"),
     "include() extension missing dot (should be '.php')"),
    (re.compile(r"require\s*\(\s*\$[a-zA-Z_][\w]*\s*\.\s*'php'\s*\)"),
     "require() extension missing dot (should be '.php')"),

    # ----------------------------------------------------------------
    # PHP missing $ on known variable names
    # ----------------------------------------------------------------
    (re.compile(
        r"^\s*(sql|conn|stmt|result|target|user|pass|pwd|query)"
        r"\s*=\s*[\"']",
        re.MULTILINE,
    ),
     "PHP variable missing $ sigil"),

    # ----------------------------------------------------------------
    # Stray characters and malformed code
    # ----------------------------------------------------------------
    (re.compile(r"Secure\s*=\s*true\s*e\s*\}"),
     "Stray character after Secure=true"),
    (re.compile(r"HttpOnly\s*=\s*true\s*e\s*\}"),
     "Stray character after HttpOnly=true"),
    (re.compile(r"^echo\s+\\\*"),
     "Malformed echo statement in patch"),
    (re.compile(r"<script>"), "Script tag in patch"),
    (re.compile(r"\^\+"), "'^+' artifact in patch"),
    (re.compile(r"Count\(\'\)"), "Corrupted Count(') in patch"),
    
    # LLM returned the input code snippet with line-number
    # prefixes instead of producing a patch. Detects the shape
    # ``4 | def foo():`` and ``12 |     return bar``.
    (re.compile(r"^\s*\d+\s*\|\s", re.MULTILINE),
     "Patch contains line-number prefixes (LLM returned the "
     "input snippet, not a patch)"),
    # New patterns from production runs:
    (re.compile(r"plugins\s+/"), "Space in include path (should be 'plugins/')"),
    (re.compile(r"\$\.,\s*\$"), "Mangled PHP concatenation ($., $)"),
    (re.compile(r"\bpre_match\b"), "Typo: pre_match should be preg_match"),
    (re.compile(r"\bdi\s+e\b"), "Typo: 'di e' should be 'die'"),
    (re.compile(r"\bin_array\([^)]*['\"][^'\"]*['\"]\s*,\s*['\"]"),
     "Malformed in_array call (string after array argument)"),
    (re.compile(r"include\([^)]*['\"]\s*\."),
     "Spurious space before concatenation in include()"),
]


# ====================================================================
# PHP-only patterns (applied when language hint is PHP)
# ====================================================================
_PHP_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"=\s*\"[^\"]*\"\s*[a-zA-Z_]"),
     "Text after a closed PHP string literal"),

    (re.compile(r"\$\$[a-zA-Z_]"),
     "Double dollar sign (variable variable) - likely a typo"),

    (re.compile(r"\bisset_\b|\bemty\b|\bempy\b"),
     "Misspelled PHP builtin"),

    (re.compile(r"preg_match\s*\(\s*['\"][^/]"),
     "preg_match pattern missing regex delimiter"),

    (re.compile(r"if\s+[a-zA-Z_$][\w$]*\s*=="),
     "if statement missing parentheses"),

    # Single-quoted superglobals do not interpolate.
    (re.compile(
        r"'(?:[^']*\$_(?:GET|POST|REQUEST|COOKIE|SESSION|SERVER|FILES|ENV))"
    ),
     "PHP superglobal inside single-quoted string "
     "(no interpolation; use double quotes or concatenation)"),

    # Unquoted array key.
    (re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|SESSION|SERVER|FILES|ENV)"
        r"\[[a-zA-Z_]\w*\]"
    ),
     "PHP superglobal array key missing quotes "
     "($_GET[key] should be $_GET['key'])"),

    # include/require path with a variable in a single-quoted string.
    (re.compile(
        r"(?:include|require)(?:_once)?\s*\(\s*'[^']*\$"
    ),
     "include/require path in single-quoted string "
     "will not interpolate variables"),

    # SQL patch still interpolates user input into the query.
    (re.compile(
        r'"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*'
        r'(?:\{\$_(?:GET|POST|REQUEST|COOKIE)|\$_(?:GET|POST|REQUEST|COOKIE))',
        re.IGNORECASE,
    ),
     "Patch still interpolates superglobal into SQL"),

    (re.compile(
        r'"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*'
        r"\$(?:user|pass|pwd|input|param|arg|query|name|email)\b",
        re.IGNORECASE,
    ),
     "Patch still concatenates user-named variable into SQL"),

    (re.compile(
        r"'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*"
        r"\$(?:user|pass|pwd|input|param|arg|query|name|email)\b",
        re.IGNORECASE,
    ),
     "Patch still uses user-named variable in SQL string literal"),
]


_LANG_PHP = "php"
_LANG_CSHARP = "csharp"
_LANG_PYTHON = "python"
_LANG_JAVA = "java"
_LANG_JS = "javascript"


def _detect_language(patch: str) -> str:
    if re.search(r"<\?php|->prepare\(|\$_(GET|POST|REQUEST)", patch):
        return _LANG_PHP
    if re.search(r"\busing\s+System\b|SqlCommand|AddWithValue", patch):
        return _LANG_CSHARP
    if re.search(r"\bdef\s+\w+\(|\bimport\s+\w+", patch):
        return _LANG_PYTHON
    if re.search(r"\bpublic\s+class\b|\bprivate\s+\w+\s+\w+\(", patch):
        return _LANG_JAVA
    if re.search(r"\bconst\s+|\blet\s+|\bvar\s+|=>", patch):
        return _LANG_JS
    return ""


def validate_patch(
    patch: str,
    language_hint: Optional[str] = None,
) -> Tuple[bool, str]:
    """Return ``(is_valid, reason_if_invalid)``.

    Empty patches are considered valid (no patch to validate).
    """
    if not patch or not patch.strip():
        return True, ""

    for pattern, reason in _INVALID_PATCH_PATTERNS:
        if pattern.search(patch):
            return False, reason

    lang = (language_hint or _detect_language(patch)).lower()
    if lang == _LANG_PHP:
        for pattern, reason in _PHP_PATTERNS:
            if pattern.search(patch):
                return False, reason

    if patch.count("(") != patch.count(")"):
        return False, "Unbalanced parentheses in patch"
    if patch.count("{") != patch.count("}"):
        return False, "Unbalanced braces in patch"

    if lang == _LANG_PHP:
        for m in re.finditer(
            r"(?:include|require)(?:_once)?\s*\(([^)]*)\)", patch,
        ):
            arg = m.group(1).strip()
            if not arg:
                continue
            if re.search(r"\.php['\"]?\s*$", arg):
                continue
            if re.search(r"\$[a-zA-Z_][\w]*\s*$", arg):
                continue
            if re.search(r"\.\s*['\"]php['\"]", arg):
                continue
            return False, (
                f"include/require argument looks malformed: "
                f"{arg[:60]}"
            )

    if not re.search(
        r"[{};=()\[\]]"
        r"|^\s*[+-]"
        r"|^\s*[a-zA-Z_][\w.-]*\s*:"
        r"|^\s*[A-Z][A-Z_]+\s"
        , patch, re.MULTILINE,
    ):
        return False, "Patch contains no recognizable code"

    if len(patch) > 8000:
        return False, "Patch exceeds maximum length"

    return True, ""