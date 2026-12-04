"""CrewAI agent/tool extraction and sink analysis via the native Python AST."""

from __future__ import annotations

import ast
from pathlib import Path

from verity.scanner.agent_common import (
    AgentSourceVisitor,
    base_tool_name,
    call_dotted_name,
    decorated_tool_name,
    kwarg_str,
    module_imports,
)
from verity.scanner.models import AstFinding, ScannerSeverity
from verity.scanner.rules import RuleDefinition

_CODE_EXEC_RULE = RuleDefinition(
    rule_id="VERITY-AST-CREWAI-CODE-EXEC",
    cwe_id="CWE-94",
    severity=ScannerSeverity.CRITICAL,
    title="CrewAI Agent with Code Execution Enabled",
    description=(
        "A CrewAI Agent enables 'allow_code_execution=True', allowing the agent to run "
        "arbitrary generated code."
    ),
    remediation=(
        "Set 'allow_code_execution=False' and validate every executed operation inside "
        "a sandbox."
    ),
)


def _uses_crewai(tree: ast.AST, imports: dict[str, str]) -> bool:
    if any(
        value == "crewai" or value.startswith("crewai.")
        for value in imports.values()
    ):
        return True
    return any(
        isinstance(node, ast.ClassDef)
        and any(
            (isinstance(base, ast.Name) and base.id == "BaseTool")
            or (isinstance(base, ast.Attribute) and base.attr == "BaseTool")
            for base in node.bases
        )
        for node in ast.walk(tree)
    )


class CrewAiAstVisitor(AgentSourceVisitor):
    """Extracts CrewAI agents and tools and flags unsafe execution sinks."""

    def _tool_context_for(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> str | None:
        return decorated_tool_name(node)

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

    def visit_Call(self, node: ast.Call) -> None:
        """Detect CrewAI ``Agent`` code execution and underlying sinks."""
        self._check_agent_call(node)
        super().visit_Call(node)

    def _check_agent_call(self, node: ast.Call) -> None:
        full = call_dotted_name(node, self.imports)
        if not (full == "Agent" or full.endswith(".Agent")):
            return
        kw = next(
            (k for k in node.keywords if k.arg == "allow_code_execution"), None
        )
        if kw is None:
            return
        if not (isinstance(kw.value, ast.Constant) and kw.value.value is True):
            return
        context = kwarg_str(node, "role") or kwarg_str(node, "name")
        self._add_finding(
            _CODE_EXEC_RULE,
            kw.value,
            context,
            "CrewAI Agent enables 'allow_code_execution=True' (arbitrary code execution).",
        )


def scan_crewai_source(
    source_code: str, file_path: str = "<string>"
) -> list[AstFinding]:
    """Scan CrewAI source text for agent/tool definitions and unsafe sinks."""
    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError:
        return []
    imports = module_imports(tree)
    if not _uses_crewai(tree, imports):
        return []
    visitor = CrewAiAstVisitor(file_path, source_code, imports)
    visitor.visit(tree)
    return visitor.findings


def scan_crewai_file(file_path: str | Path) -> list[AstFinding]:
    """Scan a CrewAI source file, returning [] on read or syntax errors."""
    path = Path(file_path)
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_crewai_source(source, file_path=str(path))
