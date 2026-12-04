"""Shared AST helpers for multi-framework agent source inspection."""

from __future__ import annotations

import ast

from verity.scanner.models import AstFinding
from verity.scanner.rules import RuleCatalog, RuleDefinition

_SUBPROCESS_NAMES: frozenset[str] = frozenset(
    {"Popen", "run", "call", "check_output", "check_call"}
)
_OS_SHELL_CALLS: frozenset[str] = frozenset({"os.system", "os.popen", "posix.system"})
_PICKLE_CALLS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "marshal.loads",
        "marshal.load",
    }
)
_YAML_CALLS: frozenset[str] = frozenset({"yaml.load", "yaml.unsafe_load"})


def module_imports(tree: ast.AST) -> dict[str, str]:
    """Collect import aliases mapping each local name to its dotted origin."""
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                imports[local] = f"{module}.{alias.name}" if module else alias.name
    return imports


def call_dotted_name(node: ast.Call, imports: dict[str, str]) -> str:
    """Resolve a call target to its dotted name using recorded import aliases."""
    parts: list[str] = []
    curr: ast.AST = node.func
    while isinstance(curr, ast.Attribute):
        parts.insert(0, curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.insert(0, curr.id)
    if not parts:
        return ""
    raw = ".".join(parts)
    head, _, rest = raw.partition(".")
    resolved = imports.get(head, head)
    return f"{resolved}.{rest}" if rest else resolved


def kwarg_str(node: ast.Call, name: str) -> str | None:
    """Return a string literal keyword argument value, if present."""
    for kw in node.keywords:
        if (
            kw.arg == name
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            return kw.value.value
    return None


def func_reference(node: ast.Call) -> str | None:
    """Return the name referenced by a ``func=`` keyword argument, if any."""
    for kw in node.keywords:
        if kw.arg == "func" and isinstance(kw.value, ast.Name):
            return kw.value.id
    return None


def _has_shell_true(node: ast.Call) -> bool:
    return any(
        kw.arg == "shell"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in node.keywords
    )


def _has_safe_loader(node: ast.Call) -> bool:
    return any(
        kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
        for kw in node.keywords
    )


def detect_sink(
    node: ast.Call, imports: dict[str, str]
) -> tuple[RuleDefinition, str] | None:
    """Return the matching rule and message for a dangerous call, if any."""
    func = node.func
    simple = func.id if isinstance(func, ast.Name) else ""
    full = call_dotted_name(node, imports)

    if simple in {"eval", "exec"}:
        return (
            RuleCatalog.RULE_CWE_94_EVAL,
            f"Direct invocation of '{simple}()' allows arbitrary code execution.",
        )
    if simple == "compile":
        return (
            RuleCatalog.RULE_CWE_94_COMPILE,
            "Invocation of 'compile()' dynamically generates executable bytecode.",
        )

    if full in _OS_SHELL_CALLS:
        return (
            RuleCatalog.RULE_CWE_78_OS_SYSTEM,
            f"Direct shell execution via '{full}'.",
        )
    is_subprocess = (
        full.startswith("subprocess.")
        or full.startswith("asyncio.subprocess.")
        or full in _SUBPROCESS_NAMES
    )
    if is_subprocess and _has_shell_true(node):
        return (
            RuleCatalog.RULE_CWE_78_SHELL_TRUE,
            f"Call to '{full}' with 'shell=True' allows command injection.",
        )

    if full in _PICKLE_CALLS:
        return (
            RuleCatalog.RULE_CWE_502_PICKLE,
            f"Insecure object deserialization via '{full}'.",
        )
    if full in _YAML_CALLS and (
        full == "yaml.unsafe_load" or not _has_safe_loader(node)
    ):
        return (
            RuleCatalog.RULE_CWE_502_UNSAFE_YAML,
            f"Insecure YAML deserialization via '{full}' without SafeLoader.",
        )
    return None


def _decorator_explicit_name(dec: ast.Call) -> str | None:
    for arg in dec.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return kwarg_str(dec, "name")


def decorated_tool_name(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> str | None:
    """Return the declared tool name when a function is decorated with ``@tool``."""
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        matched = (isinstance(target, ast.Name) and target.id == "tool") or (
            isinstance(target, ast.Attribute) and target.attr == "tool"
        )
        if not matched:
            continue
        if isinstance(dec, ast.Call):
            return _decorator_explicit_name(dec) or node.name
        return node.name
    return None


def base_tool_name(node: ast.ClassDef) -> str | None:
    """Return the tool name for a ``BaseTool`` subclass, or ``None`` otherwise."""
    is_base_tool = any(
        (isinstance(base, ast.Name) and base.id == "BaseTool")
        or (isinstance(base, ast.Attribute) and base.attr == "BaseTool")
        for base in node.bases
    )
    if not is_base_tool:
        return None
    for stmt in node.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if (
                isinstance(target, ast.Name)
                and target.id == "name"
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                return stmt.value.value
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "name"
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            return stmt.value.value
    return node.name


class AgentSourceVisitor(ast.NodeVisitor):
    """Base visitor tracking imports, tool context, and dangerous sink calls."""

    def __init__(
        self,
        file_path: str,
        source_code: str,
        imports: dict[str, str] | None = None,
    ) -> None:
        self.file_path = file_path
        self.source_code = source_code
        self.lines = source_code.splitlines()
        self.imports = imports if imports is not None else {}
        self.findings: list[AstFinding] = []
        self.current_context: str | None = None

    def _get_snippet(self, node: ast.AST) -> str:
        line_idx = getattr(node, "lineno", 1) - 1
        if 0 <= line_idx < len(self.lines):
            return self.lines[line_idx].strip()
        return ""

    def _add_finding(
        self,
        rule: RuleDefinition,
        node: ast.AST,
        context: str | None,
        message: str | None = None,
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        end_line = getattr(node, "end_lineno", line)
        end_col = getattr(node, "end_col_offset", col)
        self.findings.append(
            AstFinding(
                rule_id=rule.rule_id,
                cwe_id=rule.cwe_id,
                severity=rule.severity,
                title=rule.title,
                message=message or rule.description,
                file_path=self.file_path,
                line_number=line,
                column_number=col,
                end_line_number=end_line,
                end_column_number=end_col,
                snippet=self._get_snippet(node),
                remediation=rule.remediation,
                mcp_tool_context=context,
            )
        )

    def _handle_call(self, node: ast.Call) -> None:
        if self.current_context is None:
            return
        result = detect_sink(node, self.imports)
        if result is not None:
            rule, message = result
            self._add_finding(rule, node, self.current_context, message)

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect calls for dangerous sinks while a tool context is active."""
        self._handle_call(node)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Track tool context while traversing synchronous function definitions."""
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Track tool context while traversing asynchronous function definitions."""
        self._visit_function(node)

    def _visit_function(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> None:
        prev = self.current_context
        new_context = self._tool_context_for(node)
        if new_context is not None:
            self.current_context = new_context
        self.generic_visit(node)
        self.current_context = prev

    def _tool_context_for(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> str | None:
        return None
