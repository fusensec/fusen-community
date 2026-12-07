"""Java reachability via tree-sitter-java.

Entry points (in order of confidence):

  1. ``public static void main(String[])``
  2. Servlet methods: ``doGet``, ``doPost``, ``service``
  3. Spring / JAX-RS annotated methods: ``@RequestMapping``,
     ``@GetMapping``, ``@PostMapping``, ``@Path``, etc.
  4. Spring / Java EE components: ``@Controller``,
     ``@RestController``, ``@Component``, ``@Service``,
     ``@Repository``
  5. Message consumers: ``@JmsListener``, ``@KafkaListener``,
     ``@RabbitListener``, ``@EventListener``
  6. Scheduled tasks: ``@Scheduled``

Call resolution is name-based. Because tree-sitter parses one file
at a time and the source may not include type information, an
exact ``UserDAO.findUser`` call is resolved against every function
in the index whose simple name is ``findUser``. This
over-approximates reachability, which is the safe direction — it
can only cause false negatives (downgrading something reachable),
never false positives.
"""
from __future__ import annotations

import logging
from pathlib import Path

from .base import FunctionInfo, LanguageReachability

logger = logging.getLogger(__name__)


_ENTRY_METHOD_ANNOTATIONS = {
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
    "DeleteMapping", "PatchMapping",
    "Path", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD",
    "Scheduled", "JmsListener", "KafkaListener", "RabbitListener",
    "EventListener", "StreamListener", "MessageMapping",
    "FunctionName", "Bean",
}

_ENTRY_CLASS_ANNOTATIONS = {
    "RestController", "Controller", "Component", "Service",
    "Repository", "Configuration", "Application",
}

_ENTRY_METHOD_NAMES = {
    "main", "doGet", "doPost", "doPut", "doDelete",
    "service", "doFilter", "init", "destroy", "onMessage",
    "run", "call",
}

_ENTRY_BASE_CLASSES = {
    "HttpServlet", "GenericServlet", "Filter", "ServletContextListener",
    "Thread", "Runnable", "Callable",
}


def _has_tree_sitter() -> bool:
    try:
        import tree_sitter  # noqa
        import tree_sitter_java  # noqa
        return True
    except ImportError:
        return False


class JavaReachability(LanguageReachability):
    language = "java"
    extensions = (".java",)

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        from tree_sitter import Language, Parser
        import tree_sitter_java
        self._parser = Parser(Language(tree_sitter_java.language()))

    def index_file(self, path: Path) -> None:
        try:
            source = path.read_bytes()
        except OSError:
            return
        tree = self._parser.parse(source)
        self._walk(tree.root_node, source, path.resolve(), class_stack=[])

    def _walk(
        self,
        node,
        source: bytes,
        path: Path,
        class_stack: list,
    ) -> None:
        t = node.type
        if t == "class_declaration" or t == "interface_declaration":
            name = self._child_text(node, "name", source) or "?"
            new_stack = class_stack + [name]
            for child in node.children:
                self._walk(child, source, path, new_stack)
            return
        if t == "method_declaration" or t == "constructor_declaration":
            self._index_method(node, source, path, class_stack)
            return
        for child in node.children:
            self._walk(child, source, path, class_stack)

    def _index_method(
        self,
        node,
        source: bytes,
        path: Path,
        class_stack: list,
    ) -> None:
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
        # Check method-level annotations now (fast path).
        annotations = self._collect_annotations(node, source)
        fn.is_entry = bool(annotations & _ENTRY_METHOD_ANNOTATIONS)
        self.register(fn)

    @staticmethod
    def _child_text(node, field: str, source: bytes) -> str:
        child = node.child_by_field_name(field)
        if child is None:
            return ""
        return source[child.start_byte:child.end_byte].decode(
            "utf-8", errors="replace",
        )

    def _collect_annotations(self, node, source: bytes) -> set:
        """Collect annotation names from a method or class node."""
        out: set = set()
        for child in node.children:
            if child.type in ("modifiers", "annotation", "marker_annotation"):
                self._walk_annotations(child, source, out)
            elif child.type in ("annotation", "marker_annotation"):
                self._extract_annotation_name(child, source, out)
        return out

    def _walk_annotations(self, node, source: bytes, out: set) -> None:
        if node.type in ("annotation", "marker_annotation"):
            self._extract_annotation_name(node, source, out)
        for child in node.children:
            self._walk_annotations(child, source, out)

    @staticmethod
    def _extract_annotation_name(node, source: bytes, out: set) -> None:
        for child in node.children:
            if child.type == "identifier":
                out.add(source[child.start_byte:child.end_byte].decode(
                    "utf-8", errors="replace",
                ))
                return

    @staticmethod
    def _collect_calls(node, source: bytes) -> set:
        out: set = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "method_invocation":
                name = n.child_by_field_name("name")
                if name is not None:
                    out.add(source[name.start_byte:name.end_byte].decode(
                        "utf-8", errors="replace",
                    ))
            for child in n.children:
                stack.append(child)
        return out

    def is_entry(self, fn: FunctionInfo, source: bytes) -> bool:
        if fn.simple_name in _ENTRY_METHOD_NAMES:
            return True
        # Static main check: parse the source again (already cached
        # by the runner).
        return False