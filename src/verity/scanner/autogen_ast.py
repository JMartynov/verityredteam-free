"""AutoGen agent/tool extraction and sink analysis via the native Python AST."""

from __future__ import annotations

import ast
from pathlib import Path

from verity.scanner.agent_common import (
    AgentSourceVisitor,
    call_dotted_name,
    kwarg_str,
    module_imports,
)
from verity.scanner.models import AstFinding, ScannerSeverity
from verity.scanner.rules import RuleDefinition

_AGENT_CTORS: frozenset[str] = frozenset(
    {"ConversableAgent", "UserProxyAgent", "AssistantAgent"}
)
_REGISTER_DECORATORS: frozenset[str] = frozenset(
    {"register_for_execution", "register_for_llm"}
)

_NO_DOCKER_RULE = RuleDefinition(
    rule_id="VERITY-AST-AUTOGEN-NO-DOCKER",
    cwe_id="CWE-94",
    severity=ScannerSeverity.HIGH,
    title="AutoGen Code Execution Without Container Isolation",
    description=(
        "An AutoGen agent enables code execution with 'use_docker' disabled, running "
        "generated code directly on the host."
    ),
    remediation=(
        "Enable container isolation ('use_docker': True) or disable code execution."
    ),
)


def _decorated_tool_name(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> str | None:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in _REGISTER_DECORATORS:
            if isinstance(dec, ast.Call):
                return kwarg_str(dec, "name") or node.name
            return node.name
    return None


def _collect_registered_tools(
    tree: ast.AST, imports: dict[str, str]
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        full = call_dotted_name(node, imports)
        if not (full == "register_function" or full.endswith(".register_function")):
            continue
        func_name: str | None = None
        if node.args and isinstance(node.args[0], ast.Name):
            func_name = node.args[0].id
        else:
            for kw in node.keywords:
                if kw.arg == "func" and isinstance(kw.value, ast.Name):
                    func_name = kw.value.id
        if func_name is None:
            continue
        mapping[func_name] = kwarg_str(node, "name") or func_name
    return mapping


def _dict_disables_docker(node: ast.Dict) -> bool:
    return any(
        isinstance(key, ast.Constant)
        and key.value == "use_docker"
        and isinstance(value, ast.Constant)
        and value.value is False
        for key, value in zip(node.keys, node.values, strict=True)
    )


class AutoGenAstVisitor(AgentSourceVisitor):
    """Extracts AutoGen agents/tools and flags unsafe execution configuration."""

    def __init__(
        self,
        file_path: str,
        source_code: str,
        imports: dict[str, str] | None = None,
        registered_tools: dict[str, str] | None = None,
    ) -> None:
        super().__init__(file_path, source_code, imports)
        self.registered_tools = registered_tools or {}

    def _tool_context_for(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> str | None:
        decorated = _decorated_tool_name(node)
        if decorated is not None:
            return decorated
        return self.registered_tools.get(node.name)

    def visit_Call(self, node: ast.Call) -> None:
        """Detect AutoGen agents that execute code without container isolation."""
        self._check_agent_call(node)
        super().visit_Call(node)

    def _check_agent_call(self, node: ast.Call) -> None:
        full = call_dotted_name(node, self.imports)
        if full.rsplit(".", 1)[-1] not in _AGENT_CTORS:
            return
        kw = next(
            (k for k in node.keywords if k.arg == "code_execution_config"), None
        )
        if kw is None or not isinstance(kw.value, ast.Dict):
            return
        if not _dict_disables_docker(kw.value):
            return
        self._add_finding(
            _NO_DOCKER_RULE,
            kw.value,
            kwarg_str(node, "name"),
            "AutoGen agent enables code execution with 'use_docker' disabled.",
        )


def scan_autogen_source(
    source_code: str, file_path: str = "<string>"
) -> list[AstFinding]:
    """Scan AutoGen source text for agent/tool definitions and unsafe sinks."""
    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError:
        return []
    imports = module_imports(tree)
    visitor = AutoGenAstVisitor(
        file_path,
        source_code,
        imports,
        _collect_registered_tools(tree, imports),
    )
    visitor.visit(tree)
    return visitor.findings


def scan_autogen_file(file_path: str | Path) -> list[AstFinding]:
    """Scan an AutoGen source file, returning [] on read or syntax errors."""
    path = Path(file_path)
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_autogen_source(source, file_path=str(path))
