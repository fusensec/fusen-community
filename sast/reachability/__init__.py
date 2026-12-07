"""Per-language reachability analysis.

Public API:

    from sast.reachability import ReachabilityAnalyzer

    ra = ReachabilityAnalyzer(root=Path("./src"),
                              languages={"python", "java", "csharp", "php"})
    ra.build()
    ra.is_reachable("java", Path("UserDAO.java"), 42)  # -> bool

The analyzer dispatches per-file to a `LanguageReachability` subclass
based on the file extension. Languages whose tree-sitter grammar is
not installed are skipped with a WARNING. This is deliberate: a missing
optional dependency must not fail a scan, but the skip must not be
silent — it is recorded in ``coverage_report()``.

By default findings for languages that could not be analysed are KEPT
(fail-open), because hiding them would remove real vulnerabilities.
Pass ``strict=True`` to opt into fail-closed behaviour: strict mode
HIDES findings for any unanalysed language and should be used only
deliberately, when a gap in coverage is acceptable.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, Optional, Set

from .base import FunctionInfo, LanguageReachability

logger = logging.getLogger(__name__)


# Extensions per language. Used by the top-level dispatcher.
_EXTENSIONS: Dict[str, tuple] = {
    "python":   (".py",),
    "java":     (".java",),
    "csharp":   (".cs",),
    "php":      (".php", ".phtml", ".inc"),
}


class ReachabilityAnalyzer:
    """Top-level dispatcher. Owns one LanguageReachability per
    enabled language."""

    def __init__(
        self,
        root: Path,
        languages: Optional[Set[str]] = None,
        *,
        strict: bool = False,
    ) -> None:
        self.root = root.resolve()
        self.languages: Set[str] = set(languages or {"python"})
        self._analyzers: Dict[str, LanguageReachability] = {}
        self._built = False
        # Fail-open by default. Strict mode is an explicit opt-in that
        # HIDES findings for languages we could not analyse.
        self.strict = bool(strict)
        # language -> {"enabled", "files_indexed", "build_ok"}
        self._coverage: Dict[str, Dict[str, object]] = {
            lang: {
                "enabled": True,
                "files_indexed": 0,
                "build_ok": False,
            }
            for lang in self.languages
        }

    # ----------------------------------------------------------------
    def build(self) -> None:
        """Index every enabled language. Skips are logged at WARNING
        level and recorded in ``coverage_report()``."""
        for lang in sorted(self.languages):
            entry = self._coverage.setdefault(lang, {
                "enabled": True,
                "files_indexed": 0,
                "build_ok": False,
            })
            analyzer = self._make_analyzer(lang)
            if analyzer is None:
                entry["build_ok"] = False
                logger.warning(
                    "Reachability[%s]: no analyser available; findings for "
                    "this language will be %s",
                    lang,
                    "HIDDEN (strict mode)" if self.strict else "kept",
                )
                continue
            try:
                analyzer.build()
            except Exception as e:
                entry["build_ok"] = False
                logger.warning(
                    "Reachability[%s] build failed (%s); findings for this "
                    "language will be %s",
                    lang, e,
                    "HIDDEN (strict mode)" if self.strict else "kept",
                )
                continue
            self._analyzers[lang] = analyzer
            entry["build_ok"] = True
            entry["files_indexed"] = getattr(
                analyzer, "files_indexed", len(analyzer.by_file)
            )
            logger.info(
                "Reachability[%s]: indexed %d file(s), %d function(s)",
                lang, entry["files_indexed"], len(analyzer.functions),
            )
        self._built = True

    def _make_analyzer(
        self, lang: str,
    ) -> Optional[LanguageReachability]:
        try:
            if lang == "python":
                from .python import PythonReachability
                return PythonReachability(self.root)
            if lang == "java":
                from .java import JavaReachability
                return JavaReachability(self.root)
            if lang == "csharp":
                from .csharp import CSharpReachability
                return CSharpReachability(self.root)
            if lang == "php":
                from .php import PhpReachability
                return PhpReachability(self.root)
        except ImportError as e:
            logger.warning(
                "Reachability[%s]: grammar not installed (%s). "
                "Install with: pip install tree-sitter-%s",
                lang, e, "c-sharp" if lang == "csharp" else lang,
            )
            return None
        except Exception as e:
            logger.warning(
                "Reachability[%s]: init failed (%s)", lang, e,
            )
            return None
        logger.warning("Reachability: unknown language %r", lang)
        return None

    # ----------------------------------------------------------------
    def is_reachable(
        self, language: str, file: Path, line: int,
    ) -> bool:
        """True if the innermost enclosing function at ``file:line``
        is reachable from a conventional entry point.

        Reachability is opt-in per language. By default an unanalysed
        language/file is KEPT (fail-open): hiding it would remove real
        findings. Set ``strict=True`` on the analyzer to opt into
        fail-closed behaviour, which HIDES findings for any language
        without a working analyser — use it deliberately.

        Skips are recorded in ``coverage_report()`` and logged as
        warnings, so the control cannot look effective while silent.
        """
        analyzer = self._analyzers.get(language)
        if analyzer is None:
            entry = self._coverage.setdefault(language, {
                "enabled": language in self.languages,
                "files_indexed": 0,
                "build_ok": False,
            })
            logger.warning(
                "Reachability[%s]: no analyser/index for %s:%s — "
                "finding %s (build_ok=%s, files_indexed=%s)",
                language, file, line,
                "HIDDEN (strict mode)" if self.strict else "kept",
                entry["build_ok"], entry["files_indexed"],
            )
            if self.strict:
                return False
            return True
        return analyzer.is_reachable(file, line)

    def coverage_report(self) -> Dict[str, Dict[str, object]]:
        """Return per-language analysis coverage.

        Maps each language to ``{"enabled", "files_indexed",
        "build_ok"}`` so callers can see which languages were actually
        analysed and which were skipped (e.g. missing grammar or a
        failed build).
        """
        return {
            lang: dict(entry) for lang, entry in self._coverage.items()
        }


__all__ = ["ReachabilityAnalyzer", "FunctionInfo", "LanguageReachability"]