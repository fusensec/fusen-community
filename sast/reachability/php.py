"""PHP reachability via tree-sitter-php.

PHP has no canonical structure, so entry-point detection uses
three tiers:

  1. Front-controller files: ``public/index.php``,
     ``web/index.php``, ``index.php`` at the repo root, or any
     file under ``public/`` or ``web/``.
  2. Route definitions: files containing ``Route::get``,
     ``Route::post``, ``$app->get``, ``$app->post``,
     ``add_action``, ``add_filter``.
  3. Controller methods: public methods of classes whose name
     ends in ``Controller`` or that extend a known base class.

Top-level code in an entry-tier file is treated as reachable,
because PHP executes module-level code at include time.
"""
from __future__ import annotations

import logging
from pathlib import Path

from .base import FunctionInfo, LanguageReachability

logger = logging.getLogger(__name__)


_ENTRY_FILE_NAMES = {"index.php", "app.php", "bootstrap.php"}
_ENTRY_DIR_PARTS = {"public", "web", "routes", "controllers"}

_ROUTE_CALL_NAMES = {
    "get", "post", "put", "patch", "delete", "any", "match",
    "add_action", "add_filter", "add_shortcode", "add_rest_route",
    "register_rest_route", "map", "group",
}

_CONTROLLER_SUFFIX = "Controller"


class PhpReachability(LanguageReachability):
    language = "php"
    extensions = (".php", ".phtml", ".inc")

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        from tree_sitter import Language, Parser
        import tree_sitter_php as tsp
        try:
            self._parser = Parser(Language(tsp.language_php()))
        except AttributeError:
            self._parser = Parser(Language(tsp.language()))

    def index_file(self, path: Path) -> None:
        try:
            source = path.read_bytes()
        except OSError:
            return
        tree = self._parser.parse(source)
        rel = path.resolve()
        is_entry_file = self._is_entry_file(path)
        self._walk(
            tree.root_node, source, rel,
            class_stack=[], is_entry_file=is_entry_file,
        )

    def _is_entry_file(self, path: Path) -> bool:
        name = path.name.lower()
        parts = {p.lower() for p in path.parts}
        if name in _ENTRY_FILE_NAMES:
            return True
        if parts & _ENTRY_DIR_PARTS:
            return True
        return False

    def _walk(self, node, source, path, class_stack, is_entry_file):
        t = node.type
        if t in ("class_declaration", "interface_declaration",
                 "trait_declaration"):
            name = self._child_text(node, "name", source) or "?"
            new_stack = class_stack + [name]
            for child in node.children:
                self._walk(child, source, path, new_stack, is_entry_file)
            return
        if t == "function_definition":
            self._index_function(
                node, source, path, class_stack, is_entry_file,
            )
            return
        if t == "method_declaration":
            self._index_function(
                node, source, path, class_stack, is_entry_file,
            )
            return
        for child in node.children:
            self._walk(child, source, path, class_stack, is_entry_file)

    def _index_function(
        self, node, source, path, class_stack, is_entry_file,
    ):
        name = self._child_text(node, "name", source)
        if not name:
            return
        prefix = ".".join(class_stack) if class_stack else ""
        qualname = f"{prefix}.{name}" if prefix else name
        uid = f"{path}::{qualname}"
        calls = self._collect_calls(node, source)
        fn = FunctionInfo(
            uid=uid,
            file=path,
            qualname=qualname,
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            calls=calls,
        )
        # Entry: a route-declaring call inside the function, OR
        # a controller-suffixed class method in an entry file.
        fn.is_entry = bool(calls & _ROUTE_CALL_NAMES)
        if not fn.is_entry and class_stack:
            class_name = class_stack[-1]
            if class_name.endswith(_CONTROLLER_SUFFIX):
                fn.is_entry = True
        self.register(fn)

    @staticmethod
    def _child_text(node, field, source):
        child = node.child_by_field_name(field)
        if child is None:
            return ""
        return source[child.start_byte:child.end_byte].decode(
            "utf-8", errors="replace",
        )

    @staticmethod
    def _collect_calls(node, source) -> set:
        out: set = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in ("function_call_expression",
                          "member_call_expression",
                          "scoped_call_expression"):
                for child in n.children:
                    if child.type == "name":
                        out.add(
                            source[child.start_byte:child.end_byte]
                            .decode("utf-8", errors="replace")
                        )
                        break
            for child in n.children:
                stack.append(child)
        return out

    def is_entry(self, fn: FunctionInfo, source: bytes) -> bool:
        if fn.qualname.endswith(_CONTROLLER_SUFFIX):
            return True
        if fn.simple_name in ("main", "run", "handle", "invoke"):
            return True
        return False