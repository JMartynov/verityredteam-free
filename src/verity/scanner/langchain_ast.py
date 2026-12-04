"""LangChain tool extraction and sink analysis via the native Python AST."""

from __future__ import annotations

import ast
from pathlib import Path

from verity.scanner.agent_common import (
    AgentSourceVisitor,
    base_tool_name,
    call_dotted_name,
    decorated_tool_name,
    func_reference,
    kwarg_str,
    module_imports,
)
from verity.scanner.models import AstFinding

_TOOL_CTOR_NAMES: frozenset[str] = frozenset(
    {"Tool", "StructuredTool", "Tool.from_function", "StructuredTool.from_function"}
)


def _is_tool_constructor(full: str) -> bool:
    if full in _TOOL_CTOR_NAMES:
        return True
    return (
        full.endswith(".Tool")
        or full.endswith(".StructuredTool")
        or full.endswith("StructuredTool.from_function")
        or full.endswith(".Tool.from_function")
    )


def _collect_tool_func_map(
    tree: ast.AST, imports: dict[str, str]
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not _is_tool_constructor(call_dotted_name(node, imports)):
            continue
        name = kwarg_str(node, "name")
        ref = func_reference(node)
        if name and ref:
            mapping[ref] = name
    return mapping


class LangChainAstVisitor(AgentSourceVisitor):
    """Extracts LangChain tool declarations and flags unsafe calls in their bodies."""

    def __init__(
        self,
        file_path: str,
        source_code: str,
        imports: dict[str, str] | None = None,
        tool_func_map: dict[str, str] | None = None,
    ) -> None:
        super().__init__(file_path, source_code, imports)
        self.tool_func_map = tool_func_map or {}

    def _tool_context_for(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> str | None:
        decorated = decorated_tool_name(node)
        if decorated is not None:
            return decorated
        return self.tool_func_map.get(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Track ``BaseTool`` subclass scope while traversing class bodies."""
        tool_name = base_tool_name(node)
        if tool_name is None:
            self.generic_visit(node)
            return
        prev = self.current_context
        self.current_context = tool_name
        self.generic_visit(node)
        self.current_context = prev


def scan_langchain_source(
    source_code: str, file_path: str = "<string>"
) -> list[AstFinding]:
    """Scan LangChain source text for tool definitions and dangerous sinks."""
    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError:
        return []
    imports = module_imports(tree)
    visitor = LangChainAstVisitor(
        file_path, source_code, imports, _collect_tool_func_map(tree, imports)
    )
    visitor.visit(tree)
    return visitor.findings


def scan_langchain_file(file_path: str | Path) -> list[AstFinding]:
    """Scan a LangChain source file, returning [] on read or syntax errors."""
    path = Path(file_path)
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_langchain_source(source, file_path=str(path))
