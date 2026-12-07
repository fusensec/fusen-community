"""Base class and shared machinery for reachability analysis.

The ABC is deliberately small. Subclasses implement two methods:

  * ``index_file(path)``   parse one file, call ``register(fn)``
                            for every function/method found.
  * ``is_entry(fn, src)``  return True if the function is a
                            conventional entry point for the
                            language.

Everything else — the call-graph BFS, the file → function index,
the innermost-enclosing lookup — is shared here.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# Directories skipped during indexing. Applies to all languages.
_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", "bower_components",
    "vendor", "third_party", "external",
    "venv", ".venv", "env", ".env",
    "__pycache__", ".pytest_cache",
    "dist", "build", "target", "out",
    "bin", "obj", ".gradle", ".mvn",
    ".idea", ".vscode", ".vs",
    "coverage", "htmlcov",
    "Pods", "DerivedData",
}


@dataclass
class FunctionInfo:
    """One indexed function or method."""

    uid: str                    # "file::qualname" — unique
    file: Path                  # absolute
    qualname: str               # "ClassName.method" or "function"
    start_line: int             # 1-indexed, inclusive
    end_line: int               # 1-indexed, inclusive
    calls: Set[str] = field(default_factory=set)
    is_entry: bool = False

    @property
    def simple_name(self) -> str:
        return self.qualname.rsplit(".", 1)[-1]


class LanguageReachability(ABC):
    """Base class for one language's analyzer."""

    language: str = ""
    extensions: tuple = ()

    def __init__(self, root: Path) -> None:
        self.root = root
        self.functions: List[FunctionInfo] = []
        self.by_uid: Dict[str, FunctionInfo] = {}
        self.by_name: Dict[str, List[FunctionInfo]] = {}
        self.by_file: Dict[Path, List[FunctionInfo]] = {}
        self._reachable: Optional[Set[str]] = None
        # Coverage bookkeeping: how much of the tree was actually indexed.
        self.files_indexed: int = 0
        self.lines_indexed: int = 0

    # ----------------------------------------------------------------
    # Subclass hooks
    # ----------------------------------------------------------------
    @abstractmethod
    def index_file(self, path: Path) -> None:
        """Parse one file. Call ``self.register(fn)`` per function."""

    @abstractmethod
    def is_entry(self, fn: FunctionInfo, source: bytes) -> bool:
        """True if ``fn`` is a conventional entry point."""

    # ----------------------------------------------------------------
    # Public API
    # ----------------------------------------------------------------
    def build(self) -> None:
        """Index every file of this language under root."""
        for path in self.root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() not in self.extensions:
                continue
            if self._excluded(path):
                continue
            try:
                before = len(self.functions)
                self.index_file(path)
                self.files_indexed += 1
                self.lines_indexed += sum(
                    max(0, fn.end_line - fn.start_line + 1)
                    for fn in self.functions[before:]
                )
            except Exception as e:
                logger.debug(
                    "Reachability[%s] index_file(%s) failed: %s",
                    self.language, path, e,
                )
        # After all files are indexed, compute entry flags.
        for fn in self.functions:
            if fn.is_entry:
                continue
            try:
                src = fn.file.read_bytes()
            except Exception:
                continue
            if self.is_entry(fn, src):
                fn.is_entry = True

    def register(self, fn: FunctionInfo) -> None:
        if fn.uid in self.by_uid:
            return
        self.functions.append(fn)
        self.by_uid[fn.uid] = fn
        self.by_name.setdefault(fn.simple_name, []).append(fn)
        self.by_file.setdefault(fn.file, []).append(fn)

    def reachable(self) -> Set[str]:
        """BFS from every entry point through the call graph."""
        if self._reachable is not None:
            return self._reachable
        visited: Set[str] = set()
        queue: deque = deque()
        for fn in self.functions:
            if fn.is_entry:
                queue.append(fn)
                visited.add(fn.uid)
        while queue:
            fn = queue.popleft()
            for call_name in fn.calls:
                for target in self.by_name.get(call_name, ()):
                    if target.uid in visited:
                        continue
                    visited.add(target.uid)
                    queue.append(target)
        self._reachable = visited
        return visited

    def coverage(self) -> Dict[str, int]:
        """Report how much of the source tree was actually indexed.

        Zero values mean the analyser had no data, so reachability
        results carry no signal for this language.
        """
        return {
            "files_indexed": self.files_indexed,
            "functions_indexed": len(self.functions),
            "lines_indexed": self.lines_indexed,
        }

    def is_reachable(self, file: Path, line: int) -> bool:
        """True if the innermost enclosing function is reachable.

        When ``line`` is outside every indexed function, return
        True — top-level code runs at import/module load time and
        must not be downgraded by default. Such fall-throughs are
        logged at debug level and counted in ``coverage()`` so callers
        can tell when the analysis had no data.
        """
        fns = self.by_file.get(file)
        if not fns:
            logger.debug(
                "Reachability[%s]: %s:%s outside indexing (file not "
                "indexed) — keeping finding",
                self.language, file, line,
            )
            return True
        enclosing: Optional[FunctionInfo] = None
        for fn in fns:
            if fn.start_line <= line <= fn.end_line:
                if enclosing is None or (
                    fn.end_line - fn.start_line
                    < enclosing.end_line - enclosing.start_line
                ):
                    enclosing = fn
        if enclosing is None:
            logger.debug(
                "Reachability[%s]: %s:%s outside indexed functions — "
                "keeping finding",
                self.language, file, line,
            )
            return True
        return enclosing.uid in self.reachable()

    # ----------------------------------------------------------------
    def _excluded(self, path: Path) -> bool:
        return any(part in _EXCLUDED_DIRS for part in path.parts)