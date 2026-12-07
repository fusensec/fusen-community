"""Python reachability via the stdlib ``ast`` module.

Ported from the previous single-file ``sast/reachability.py``. The
logic is unchanged: walk every Python file, index top-level
functions and class methods, detect entry points by name and by
the presence of ``if __name__ == "__main__":``.
"""
from __future__ import annotations

import ast
import logging
from pathlib import Path

from .base import FunctionInfo, LanguageReachability

logger = logging.getLogger(__name__)


_ENTRY_FUNCTION_NAMES = {
    "main", "run", "start", "handle", "dispatch",
    "handler", "entry_point",
}


class PythonReachability(LanguageReachability):
    language = "python"
    extensions = (".py",)

    def index_file(self, path: Path) -> None:
        try:
            source = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            return
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as e:
            logger.debug("Python parse error in %s: %s", path, e)
            return
        rel = path.resolve()
        self._walk(tree, rel)

    def _walk(self, tree: ast.AST, path: Path) -> None:
        # Top-level functions and classes
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add_function(node, path, class_prefix="")
            elif isinstance(node, ast.ClassDef):
                for child in node.body:
                    if isinstance(
                        child, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ):
                        self._add_function(
                            child, path, class_prefix=node.name,
                        )

    def _add_function(
        self,
        node: ast.AST,
        path: Path,
        class_prefix: str,
    ) -> None:
        name = node.name
        qualname = f"{class_prefix}.{name}" if class_prefix else name
        uid = f"{path}::{qualname}"
        calls = self._collect_calls(node)
        fn = FunctionInfo(
            uid=uid,
            file=path,
            qualname=qualname,
            start_line=node.lineno,
            end_line=getattr(node, "end_lineno", node.lineno),
            calls=calls,
        )
        self.register(fn)

    @staticmethod
    def _collect_calls(node: ast.AST) -> set:
        out: set = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                f = child.func
                if isinstance(f, ast.Name):
                    out.add(f.id)
                elif isinstance(f, ast.Attribute):
                    out.add(f.attr)
        return out

    def is_entry(self, fn: FunctionInfo, source: bytes) -> bool:
        if fn.simple_name in _ENTRY_FUNCTION_NAMES:
            return True
        # ``if __name__ == "__main__"`` at module scope: any
        # top-level function called from there is an entry.
        # Simplified: if the file contains a main guard, treat
        # every top-level function as reachable.
        try:
            text = source.decode("utf-8", errors="ignore")
        except Exception:
            return False
        if '__name__' in text and '__main__' in text:
            return "." not in fn.qualname
        return False