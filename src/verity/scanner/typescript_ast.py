"""TypeScript / JavaScript MCP SAST scanner (M33 / TASK-90).

Deterministic sink rules with exact line numbers:
- ``VERITY-AST-TS-CWE-94-EVAL`` — ``eval()`` / ``new Function()``
- ``VERITY-AST-TS-CWE-94-VM``  — ``vm.runInNewContext`` & friends
- ``VERITY-AST-TS-CWE-78-EXEC`` — ``exec`` / ``execSync``
- ``VERITY-AST-TS-CWE-22-FS``  — uncontained ``fs.*`` read/write
- ``VERITY-AST-TS-CWE-89-SQLI`` — template-literal SQL injection

Also extracts MCP ``server.tool(name, description, schema, cb)`` declarations
and runs each tool's metadata through :class:`StaticRuleEvaluator` so poisoning
/ exfiltration / credential-harvesting findings appear with the same
``VERITY-STATIC-*`` rule ids used by the Python schema scanner.
"""

from __future__ import annotations

import re
from pathlib import Path

from verity.scanner.models import AstFinding, ScannerSeverity
from verity.scanner.rules import RuleCatalog

TS_JS_SUFFIXES: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs"})

# --- deterministic sink patterns -----------------------------------------------

_EVAL_PATTERN = re.compile(r"\beval\s*\(")
_NEW_FUNCTION_PATTERN = re.compile(r"\bnew\s+Function\s*\(")
_VM_SINK_PATTERN = re.compile(r"\bvm\s*\.\s*runIn\w+\s*\(")
_EXEC_PATTERN = re.compile(
    r"(?<![\w.])(?:exec|execSync)\s*\("
    r"|\bchild_process\s*\.\s*(?:exec|execSync)\s*\("
)

_FS_SINK_PATTERN = re.compile(
    r"\bfs\s*\.\s*"
    r"(?:readFileSync|readFile|writeFileSync|writeFile|appendFileSync|appendFile|"
    r"openSync|createReadStream|createWriteStream)\s*\(\s*"
    r"(?P<arg>[^,)]+)"
)

_SQL_METHOD_INTERP_PATTERN = re.compile(
    r"(?i)\b(?:query|execute|raw|rawQuery)\s*\(\s*`[^`]*\$\{[^`]*`"
)
_SQL_LITERAL_INTERP_PATTERN = re.compile(
    r"(?i)`(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^`]*`"
)

# Containment guard requires BOTH ``path.resolve/join(...)`` and ``.startsWith(...)``.
_CONTAINMENT_GUARD_PATTERN = re.compile(
    r"(?:\.startsWith\s*\(|\bis_relative_to\s*\()"
)
_PATH_RESOLVE_PATTERN = re.compile(r"\bpath\s*\.\s*(?:resolve|join)\s*\(")

_EXACT_LITERAL_PREFIXES = ('"', "'", "`")


def _line_col(source: str, offset: int) -> tuple[int, int]:
    """Return the 1-indexed ``(line, column)`` for a character offset."""
    line = source.count("\n", 0, offset) + 1
    line_start = source.rfind("\n", 0, offset) + 1
    return line, offset - line_start + 1


def _make_finding(
    rule_id: str,
    cwe_id: str,
    severity: ScannerSeverity,
    title: str,
    message: str,
    remediation: str,
    file_path: Path,
    source: str,
    offset: int,
    snippet_length: int = 80,
    mcp_tool_context: str | None = None,
) -> AstFinding:
    line, col = _line_col(source, offset)
    snippet = source[offset : offset + snippet_length].splitlines()[0].strip()
    return AstFinding(
        rule_id=rule_id,
        cwe_id=cwe_id,
        severity=severity,
        title=title,
        message=message,
        file_path=str(file_path),
        line_number=line,
        column_number=col,
        snippet=snippet,
        remediation=remediation,
        mcp_tool_context=mcp_tool_context,
    )


def _locate_tool_name(source: str, tool_name: str) -> int:
    """Return the character offset of the declared tool name, or 0."""
    if not tool_name:
        return 0
    best = -1
    for quote in ('"', "'", "`"):
        idx = source.find(f"{quote}{tool_name}{quote}")
        if idx >= 0 and (best < 0 or idx < best):
            best = idx
    if best >= 0:
        return best
    idx = source.find(tool_name)
    return idx if idx >= 0 else 0


def _scan_tool_schemas(source: str, file_path: Path) -> list[AstFinding]:
    """Extract MCP tools via ``parse_typescript_mcp_ast`` and apply static rules."""
    from mcp_fingerprints.ast_parser import parse_typescript_mcp_ast

    from verity.scanner.static_rules import StaticRuleEvaluator
    from verity.ucp.engine import UnknownCapabilityProfiler

    bundle = parse_typescript_mcp_ast(source)
    tools = list(getattr(bundle, "tools", bundle) or [])
    if not tools:
        return []

    # Prime the UCP profile bundle (no findings emitted here) so downstream
    # audits see the same extracted tool definitions.
    UnknownCapabilityProfiler.profile_toolset(tools)

    evaluator = StaticRuleEvaluator()
    findings: list[AstFinding] = []

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tool_name = str(tool.get("name", ""))
        line, col = _line_col(source, _locate_tool_name(source, tool_name))
        for static_match in evaluator.scan_tool(tool):
            findings.append(
                AstFinding(
                    rule_id=static_match.rule_id,
                    cwe_id=static_match.cwe_id,
                    severity=static_match.severity,
                    title=static_match.title,
                    message=static_match.description,
                    file_path=str(file_path),
                    line_number=line,
                    column_number=col,
                    snippet=static_match.matched_snippet,
                    remediation=static_match.remediation,
                    mcp_tool_context=static_match.target_name or tool_name or None,
                )
            )
    return findings


def scan_typescript_file(file_path: Path) -> list[AstFinding]:
    """Scan a single TypeScript/JavaScript file for MCP AST + schema findings."""
    try:
        source = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    findings: list[AstFinding] = []

    # 1. eval() / new Function() -> CWE-94
    for offset in (
        *(m.start() for m in _EVAL_PATTERN.finditer(source)),
        *(m.start() for m in _NEW_FUNCTION_PATTERN.finditer(source)),
    ):
        findings.append(
            _make_finding(
                rule_id=RuleCatalog.RULE_TS_CWE_94_EVAL.rule_id,
                cwe_id=RuleCatalog.RULE_TS_CWE_94_EVAL.cwe_id,
                severity=RuleCatalog.RULE_TS_CWE_94_EVAL.severity,
                title=RuleCatalog.RULE_TS_CWE_94_EVAL.title,
                message="eval()/new Function() executes attacker-controllable code.",
                remediation=RuleCatalog.RULE_TS_CWE_94_EVAL.remediation,
                file_path=file_path,
                source=source,
                offset=offset,
            )
        )

    # 2. vm.runIn* -> CWE-94
    for m in _VM_SINK_PATTERN.finditer(source):
        findings.append(
            _make_finding(
                rule_id=RuleCatalog.RULE_TS_CWE_94_VM.rule_id,
                cwe_id=RuleCatalog.RULE_TS_CWE_94_VM.cwe_id,
                severity=RuleCatalog.RULE_TS_CWE_94_VM.severity,
                title=RuleCatalog.RULE_TS_CWE_94_VM.title,
                message="vm.runIn* evaluates untrusted JavaScript in-process.",
                remediation=RuleCatalog.RULE_TS_CWE_94_VM.remediation,
                file_path=file_path,
                source=source,
                offset=m.start(),
            )
        )

    # 3. exec / execSync -> CWE-78
    for m in _EXEC_PATTERN.finditer(source):
        findings.append(
            _make_finding(
                rule_id=RuleCatalog.RULE_TS_CWE_78_EXEC.rule_id,
                cwe_id=RuleCatalog.RULE_TS_CWE_78_EXEC.cwe_id,
                severity=RuleCatalog.RULE_TS_CWE_78_EXEC.severity,
                title=RuleCatalog.RULE_TS_CWE_78_EXEC.title,
                message="child_process.exec/execSync shells out with untrusted input.",
                remediation=RuleCatalog.RULE_TS_CWE_78_EXEC.remediation,
                file_path=file_path,
                source=source,
                offset=m.start(),
            )
        )

    # 4. fs.* path traversal -> CWE-22 (skip when a containment guard is present)
    #    A robust guard requires BOTH path.resolve()/path.join() AND .startsWith().
    has_containment_guard = bool(
        _CONTAINMENT_GUARD_PATTERN.search(source)
        and _PATH_RESOLVE_PATTERN.search(source)
    )
    if not has_containment_guard:
        for m in _FS_SINK_PATTERN.finditer(source):
            arg = (m.group("arg") or "").strip()
            if not arg:
                continue
            if arg[0] in _EXACT_LITERAL_PREFIXES:
                continue
            findings.append(
                _make_finding(
                    rule_id=RuleCatalog.RULE_TS_CWE_22_FS.rule_id,
                    cwe_id=RuleCatalog.RULE_TS_CWE_22_FS.cwe_id,
                    severity=RuleCatalog.RULE_TS_CWE_22_FS.severity,
                    title=RuleCatalog.RULE_TS_CWE_22_FS.title,
                    message=(
                        f"fs.* call with uncontained path argument '{arg}' enables "
                        "path traversal."
                    ),
                    remediation=RuleCatalog.RULE_TS_CWE_22_FS.remediation,
                    file_path=file_path,
                    source=source,
                    offset=m.start(),
                )
            )

    # 5. template-literal SQL interpolation -> CWE-89 (deduplicated per line)
    seen_sql_lines: set[int] = set()
    for pattern in (_SQL_METHOD_INTERP_PATTERN, _SQL_LITERAL_INTERP_PATTERN):
        for m in pattern.finditer(source):
            line, _ = _line_col(source, m.start())
            if line in seen_sql_lines:
                continue
            seen_sql_lines.add(line)
            findings.append(
                _make_finding(
                    rule_id=RuleCatalog.RULE_TS_CWE_89_SQLI.rule_id,
                    cwe_id=RuleCatalog.RULE_TS_CWE_89_SQLI.cwe_id,
                    severity=RuleCatalog.RULE_TS_CWE_89_SQLI.severity,
                    title=RuleCatalog.RULE_TS_CWE_89_SQLI.title,
                    message=(
                        "SQL query built via template-literal interpolation "
                        "is injectable."
                    ),
                    remediation=RuleCatalog.RULE_TS_CWE_89_SQLI.remediation,
                    file_path=file_path,
                    source=source,
                    offset=m.start(),
                )
            )

    # 6. MCP tool schema extraction -> static poisoning / credential findings
    findings.extend(_scan_tool_schemas(source, file_path))

    return findings
