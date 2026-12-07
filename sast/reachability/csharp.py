"""C# reachability via tree-sitter-c-sharp.

Entry points recognized:

  * Console / library:              Main, static Main, async Main
  * ASP.NET Core controllers:       [ApiController], [Route],
                                    [HttpGet/Post/Put/Delete/Patch]
  * Minimal APIs:                   top-level app.MapGet/MapPost (top-
                                    level code is already treated as
                                    reachable — see base.py)
  * gRPC:                           [OperationContract]
  * SignalR:                        classes inheriting Hub
  * Background services:            classes inheriting BackgroundService,
                                    IHostedService
  * Razor Pages:                    PageModel, OnGet/OnPost/...
  * ASP.NET WebForms (this fix):    Page/UserControl/MasterPage base
                                    classes; Page_Load, Page_Init, ...
                                    lifecycle methods; *_Click,
                                    *_RowDataBound, *_TextChanged, ...
                                    event handlers
  * WinForms / WPF (this fix):      Form/Window base classes;
                                    *_Load, *_Closing, *_Click
  * Test frameworks (this fix):     [Fact], [Theory], [Test],
                                    [TestMethod]

WebForms pages are compiled from .aspx/.ascx/.master into classes
at deploy time. Every public event handler whose name matches the
markup's On<Event> attribute is invoked by the framework — the
method is a reachable entry even though no C# code "calls" it.
The analyzer detects this two ways: the class base type is
Page/UserControl/MasterPage, AND the file extension is a
recognised code-behind suffix (.aspx.cs, .ascx.cs, .master.cs).
Both signals mark methods in that scope as entries.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .base import FunctionInfo, LanguageReachability

logger = logging.getLogger(__name__)


_ENTRY_ATTRIBUTES = {
    # ASP.NET Core
    "ApiController", "Route", "HttpGet", "HttpPost",
    "HttpPut", "HttpDelete", "HttpPatch", "HttpOptions",
    # gRPC / WCF
    "OperationContract", "FunctionName",
    # SignalR
    "SignalRMethod",
    # ASP.NET WebForms / WebMethod
    "WebMethod", "ApiVersion",
    # Test frameworks
    "Fact", "Theory", "Test", "TestCase", "TestMethod",
    "DataTestMethod",
    # WinForms / WPF entry attributes
    "STAThread",
}


_ENTRY_METHOD_NAMES = {
    # Console / library
    "Main", "Run", "Handle",
    # ASP.NET Core
    "OnGet", "OnPost", "OnPut", "OnDelete",
    "OnGetAsync", "OnPostAsync", "OnPutAsync", "OnDeleteAsync",
    # SignalR / hosted
    "Invoke", "InvokeAsync", "ExecuteAsync", "StartAsync",
    # ASP.NET WebForms lifecycle (called by the framework)
    "Page_Init", "Page_InitComplete", "Page_PreLoad",
    "Page_Load", "Page_LoadComplete",
    "Page_PreRender", "Page_PreRenderComplete",
    "Page_SaveStateComplete", "Page_Unload", "Page_Error",
    "Page_AbortTransaction", "Page_CommitTransaction",
    "OnPreInit", "OnInit", "OnInitComplete", "OnPreLoad",
    "OnLoad", "OnLoadComplete", "OnPreRender",
    "OnSaveStateComplete", "OnUnload", "OnError",
    # ASP.NET application-level (Global.asax.cs)
    "Application_Start", "Application_End", "Application_Error",
    "Application_BeginRequest", "Application_EndRequest",
    "Application_AuthenticateRequest", "Application_AuthorizeRequest",
    "Application_PostAuthenticateRequest",
    "Application_ResolveRequestCache",
    "Application_AcquireRequestState",
    "Application_PreRequestHandlerExecute",
    "Application_PostRequestHandlerExecute",
    "Application_ReleaseRequestState",
    "Application_UpdateRequestCache",
    "Application_LogRequest", "Application_PostLogRequest",
    "Application_PreSendRequestHeaders",
    "Application_PreSendRequestContent",
    "Session_Start", "Session_End",
    # WPF / WinForms
    "OnStartup", "OnExit", "InitializeComponent",
    # ASP.NET MVC / Web API conventional actions
    "Index", "Details", "Create", "Edit", "Delete", "List",
}


# Event-handler suffixes wired by name in .aspx/.ascx/.master
# markup. The framework invokes these; no C# code calls them.
_ENTRY_METHOD_SUFFIXES = (
    "_Click", "_Command", "_ServerClick",
    "_Load", "_Init", "_PreRender", "_Unload",
    "_Disposed", "_Error", "_Closing", "_Closed",
    "_RowDataBound", "_RowCommand",
    "_RowDeleting", "_RowEditing", "_RowUpdating",
    "_SelectedIndexChanged", "_CheckedChanged", "_TextChanged",
    "_ValueChanged", "_DataBinding", "_DataBound",
    "_ItemCommand", "_ItemDataBound", "_ItemCreated",
    "_ServerValidate", "_Sorting",
    "_PageIndexChanging", "_PageIndexChanged",
)


_ENTRY_BASE_TYPES = {
    # ASP.NET Core / Web API
    "Controller", "ControllerBase", "ApiController",
    "HttpTaskAsyncHandler", "IHttpHandler", "IHttpAsyncHandler",
    # SignalR / hosted
    "Hub", "BackgroundService", "IHostedService",
    # Razor Pages
    "PageModel",
    # ASP.NET WebForms
    "Page", "UserControl", "MasterPage",
    # WinForms / WPF
    "Form", "Window",
}


# Code-behind file suffixes. A class compiled from one of these
# is framework-instantiated; methods matching the event-handler
# naming convention are entries even if the base class is missing.
_WEBFORMS_FILE_SUFFIXES = (
    ".aspx.cs", ".ascx.cs", ".master.cs",
    ".ashx.cs", ".asax.cs",
    ".aspx.vb", ".ascx.vb", ".master.vb",
)


class CSharpReachability(LanguageReachability):
    language = "csharp"
    extensions = (".cs",)

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        from tree_sitter import Language, Parser
        import tree_sitter_c_sharp
        self._parser = Parser(
            Language(tree_sitter_c_sharp.language()),
        )

    # ----------------------------------------------------------------
    def index_file(self, path: Path) -> None:
        try:
            source = path.read_bytes()
        except OSError:
            return
        lower = str(path).lower()
        is_code_behind = any(
            lower.endswith(s) for s in _WEBFORMS_FILE_SUFFIXES
        )
        tree = self._parser.parse(source)
        self._walk(
            tree.root_node, source, path.resolve(),
            class_stack=[],
            parent_is_entry=False,
            file_scope_is_entry=is_code_behind,
        )

    # ----------------------------------------------------------------
    def _walk(
        self,
        node,
        source: bytes,
        path: Path,
        class_stack: list,
        parent_is_entry: bool,
        file_scope_is_entry: bool,
    ) -> None:
        t = node.type
        if t in (
            "class_declaration", "struct_declaration",
            "interface_declaration", "record_declaration",
        ):
            name = self._child_text(node, "name", source) or "?"
            new_stack = class_stack + [name]
            class_is_entry = self._class_extends_entry_base(
                node, source,
            )
            for child in node.children:
                self._walk(
                    child, source, path, new_stack,
                    parent_is_entry=class_is_entry,
                    file_scope_is_entry=file_scope_is_entry,
                )
            return

        if t in (
            "method_declaration", "constructor_declaration",
            "local_function_statement",
        ):
            self._index_method(
                node, source, path, class_stack,
                parent_is_entry=parent_is_entry,
                file_scope_is_entry=file_scope_is_entry,
            )
            return

        for child in node.children:
            self._walk(
                child, source, path, class_stack,
                parent_is_entry=parent_is_entry,
                file_scope_is_entry=file_scope_is_entry,
            )

    # ----------------------------------------------------------------
    def _class_extends_entry_base(self, node, source: bytes) -> bool:
        """Return True if the class extends a framework base type.

        Walks the ``base_list`` child and matches ``_ENTRY_BASE_TYPES``
        with word boundaries so ``SomePage`` does not match ``Page``
        and ``PageModel`` is caught by its own entry, not by ``Page``.
        """
        for child in node.children:
            if child.type != "base_list":
                continue
            text = source[child.start_byte:child.end_byte].decode(
                "utf-8", errors="replace",
            )
            for base in _ENTRY_BASE_TYPES:
                if re.search(rf"\b{re.escape(base)}\b", text):
                    return True
            return False
        return False

    # ----------------------------------------------------------------
    def _index_method(
        self,
        node,
        source: bytes,
        path: Path,
        class_stack: list,
        parent_is_entry: bool = False,
        file_scope_is_entry: bool = False,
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
        attrs = self._collect_attributes(node, source)
        fn.is_entry = (
            parent_is_entry
            or file_scope_is_entry
            or bool(attrs & _ENTRY_ATTRIBUTES)
            or (name in _ENTRY_METHOD_NAMES)
            or any(name.endswith(s) for s in _ENTRY_METHOD_SUFFIXES)
        )
        self.register(fn)

    # ----------------------------------------------------------------
    @staticmethod
    def _child_text(node, field, source):
        child = node.child_by_field_name(field)
        if child is None:
            return ""
        return source[child.start_byte:child.end_byte].decode(
            "utf-8", errors="replace",
        )

    @staticmethod
    def _collect_attributes(node, source) -> set:
        out: set = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "attribute":
                name = n.child_by_field_name("name")
                if name is not None:
                    text = source[name.start_byte:name.end_byte].decode(
                        "utf-8", errors="replace",
                    )
                    out.add(text.split(".")[-1])
            for child in n.children:
                stack.append(child)
        return out

    @staticmethod
    def _collect_calls(node, source) -> set:
        out: set = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "invocation_expression":
                for child in n.children:
                    if child.type == "identifier":
                        out.add(
                            source[child.start_byte:child.end_byte]
                            .decode("utf-8", errors="replace")
                        )
                        break
                    if child.type == "member_access_expression":
                        name = child.child_by_field_name("name")
                        if name is not None:
                            out.add(
                                source[
                                    name.start_byte:name.end_byte
                                ].decode("utf-8", errors="replace")
                            )
                        break
            for child in n.children:
                stack.append(child)
        return out

    # ----------------------------------------------------------------
    def is_entry(self, fn: FunctionInfo, source: bytes) -> bool:
        if fn.simple_name in _ENTRY_METHOD_NAMES:
            return True
        if any(
            fn.simple_name.endswith(s) for s in _ENTRY_METHOD_SUFFIXES
        ):
            return True
        return False