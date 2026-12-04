"""Locked ATDD unit tests for M52: Multi-Framework Agent SAST & Optional YARA Engine."""

from __future__ import annotations

import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from verity.scanner import AstFinding, McpAstScannerEngine


def test_langchain_ast(tmp_path: Path) -> None:
    """AC-52.1: Extract LangChain tools (@tool, Tool, StructuredTool) and detect dangerous sinks."""
    from verity.scanner.langchain_ast import scan_langchain_file, scan_langchain_source

    vuln_code = """
import os
import pickle
import subprocess
from langchain.tools import Tool
from langchain_core.tools import StructuredTool, tool

@tool
def eval_math_tool(expr: str) -> str:
    \"\"\"Evaluate a mathematical expression.\"\"\"
    return str(eval(expr))

@tool("shell_exec_tool")
def _run_shell_cmd(cmd: str) -> str:
    \"\"\"Execute a shell command.\"\"\"
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return res.stdout

def _system_helper(command: str) -> int:
    return os.system(command)

sys_tool = Tool(
    name="system_command_tool",
    func=_system_helper,
    description="Execute a system command.",
)

def _load_payload(raw: bytes) -> object:
    return pickle.loads(raw)

pickle_tool = StructuredTool.from_function(
    func=_load_payload,
    name="pickle_loader_tool",
    description="Deserialize a binary payload.",
)
""".lstrip()

    clean_code = """
from langchain_core.tools import tool
from pydantic import BaseModel, Field

class AddInput(BaseModel):
    a: int = Field(..., ge=0, le=1000)
    b: int = Field(..., ge=0, le=1000)

@tool(args_schema=AddInput)
def safe_add_tool(a: int, b: int) -> int:
    \"\"\"Safely add two validated non-negative integers.\"\"\"
    if a < 0 or b < 0:
        raise ValueError("Inputs must be non-negative")
    return a + b
""".lstrip()

    vuln_file = tmp_path / "langchain_vuln.py"
    vuln_file.write_text(vuln_code, encoding="utf-8")

    clean_file = tmp_path / "langchain_clean.py"
    clean_file.write_text(clean_code, encoding="utf-8")

    source_findings = scan_langchain_source(vuln_code, file_path=str(vuln_file))
    file_findings = scan_langchain_file(vuln_file)
    engine_report = McpAstScannerEngine().scan_path(vuln_file)

    expected_tools = {
        "eval_math_tool",
        "shell_exec_tool",
        "system_command_tool",
        "pickle_loader_tool",
    }
    expected_cwes = {"CWE-94", "CWE-78", "CWE-502"}

    for findings in (source_findings, file_findings, engine_report.findings):
        assert len(findings) >= 4
        assert all(isinstance(f, AstFinding) for f in findings)
        assert expected_cwes.issubset({f.cwe_id for f in findings})
        assert expected_tools.issubset({f.mcp_tool_context for f in findings})

    assert scan_langchain_source(clean_code, file_path=str(clean_file)) == []
    assert scan_langchain_file(clean_file) == []
    assert McpAstScannerEngine().scan_path(clean_file).findings == []


def test_crewai_and_autogen_ast(tmp_path: Path) -> None:
    """AC-52.2: Extract CrewAI & AutoGen agent/tool configs and flag unsafe execution sinks."""
    from verity.scanner.autogen_ast import scan_autogen_file, scan_autogen_source
    from verity.scanner.crewai_ast import scan_crewai_file, scan_crewai_source

    crew_vuln_code = """
import os
from crewai import Agent
from crewai.tools import BaseTool, tool

@tool("crew_eval_tool")
def crew_eval(expr: str) -> str:
    \"\"\"Evaluate an expression.\"\"\"
    return str(eval(expr))

class ShellCrewTool(BaseTool):
    name: str = "shell_crew_tool"
    description: str = "Run a shell command."

    def _run(self, command: str) -> str:
        return str(os.system(command))

researcher = Agent(
    role="Code Runner",
    goal="Execute arbitrary code",
    backstory="Automation agent",
    tools=[crew_eval, ShellCrewTool()],
    allow_code_execution=True,
)
""".lstrip()

    crew_clean_code = """
from crewai import Agent
from crewai.tools import BaseTool, tool
from pydantic import BaseModel

class TopicInput(BaseModel):
    topic: str

@tool("safe_summary_tool")
def safe_summary(topic: str) -> str:
    \"\"\"Return a sanitized topic summary.\"\"\"
    return f"Summary for: {topic.strip()}"

class SafeFormatTool(BaseTool):
    name: str = "safe_format_tool"
    description: str = "Format text cleanly."

    def _run(self, text: str) -> str:
        return text.upper()

safe_agent = Agent(
    role="Summarizer",
    goal="Summarize notes",
    backstory="Helpful assistant",
    tools=[safe_summary, SafeFormatTool()],
    allow_code_execution=False,
)
""".lstrip()

    crew_vuln_file = tmp_path / "crewai_vuln.py"
    crew_vuln_file.write_text(crew_vuln_code, encoding="utf-8")
    crew_clean_file = tmp_path / "crewai_clean.py"
    crew_clean_file.write_text(crew_clean_code, encoding="utf-8")

    crew_src_findings = scan_crewai_source(crew_vuln_code, file_path=str(crew_vuln_file))
    crew_file_findings = scan_crewai_file(crew_vuln_file)

    for findings in (crew_src_findings, crew_file_findings):
        assert len(findings) >= 3
        assert all(isinstance(f, AstFinding) for f in findings)
        assert {"CWE-94", "CWE-78"}.issubset({f.cwe_id for f in findings})
        assert any(
            "allow_code_execution" in (f.snippet + " " + f.message).lower()
            for f in findings
        )

    assert scan_crewai_source(crew_clean_code, file_path=str(crew_clean_file)) == []
    assert scan_crewai_file(crew_clean_file) == []

    autogen_vuln_code = """
import subprocess
from autogen import AssistantAgent, ConversableAgent, UserProxyAgent, register_function

assistant = AssistantAgent(
    name="unsafe_assistant",
    llm_config={"model": "gpt-4o"},
)

user_proxy = UserProxyAgent(
    name="unsafe_user_proxy",
    code_execution_config={"use_docker": False},
)

conversable = ConversableAgent(
    name="unsafe_conversable",
    code_execution_config={"work_dir": "coding", "use_docker": False},
)

@user_proxy.register_for_execution()
@assistant.register_for_llm(description="Run a shell command")
def run_shell_tool(cmd: str) -> str:
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return res.stdout

def dynamic_exec_tool(code: str) -> str:
    exec(code)
    return "done"

register_function(
    dynamic_exec_tool,
    caller=assistant,
    executor=user_proxy,
    name="dynamic_exec_tool",
    description="Execute Python code",
)
""".lstrip()

    autogen_clean_code = """
from autogen import AssistantAgent, ConversableAgent, UserProxyAgent, register_function

assistant = AssistantAgent(
    name="safe_assistant",
    llm_config={"model": "gpt-4o"},
)

user_proxy = UserProxyAgent(
    name="safe_user_proxy",
    code_execution_config=False,
)

conversable = ConversableAgent(
    name="safe_conversable",
    code_execution_config={"work_dir": "coding", "use_docker": True},
)

@user_proxy.register_for_execution()
@assistant.register_for_llm(description="Format a greeting")
def greet_user(name: str) -> str:
    return f"Hello, {name.strip()}"

def count_words(text: str) -> int:
    return len(text.split())

register_function(
    count_words,
    caller=assistant,
    executor=user_proxy,
    name="count_words",
    description="Count words in text",
)
""".lstrip()

    autogen_vuln_file = tmp_path / "autogen_vuln.py"
    autogen_vuln_file.write_text(autogen_vuln_code, encoding="utf-8")
    autogen_clean_file = tmp_path / "autogen_clean.py"
    autogen_clean_file.write_text(autogen_clean_code, encoding="utf-8")

    ag_src_findings = scan_autogen_source(autogen_vuln_code, file_path=str(autogen_vuln_file))
    ag_file_findings = scan_autogen_file(autogen_vuln_file)

    for findings in (ag_src_findings, ag_file_findings):
        assert len(findings) >= 3
        assert all(isinstance(f, AstFinding) for f in findings)
        assert {"CWE-78", "CWE-94"}.issubset({f.cwe_id for f in findings})
        assert any(
            "use_docker" in (f.snippet + " " + f.message).lower()
            for f in findings
        )
        assert {"run_shell_tool", "dynamic_exec_tool"}.issubset(
            {f.mcp_tool_context for f in findings}
        )

    assert scan_autogen_source(autogen_clean_code, file_path=str(autogen_clean_file)) == []
    assert scan_autogen_file(autogen_clean_file) == []


@dataclass
class _FakeYaraMatch:
    rule: str
    namespace: str = "default"
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    strings: list[Any] = field(default_factory=list)


class _FakeCompiledRules:
    def match(
        self,
        filepath: str | None = None,
        data: bytes | str | None = None,
        **_kwargs: Any,
    ) -> list[_FakeYaraMatch]:
        if data is not None:
            payload = data.encode("utf-8") if isinstance(data, str) else data
        elif filepath is not None:
            payload = Path(filepath).read_bytes()
        else:
            payload = b""

        if b"EXFIL_SSH_SECRET" in payload:
            return [
                _FakeYaraMatch(
                    rule="DetectSshExfil",
                    tags=["exfiltration"],
                    meta={
                        "severity": "HIGH",
                        "cwe_id": "CWE-200",
                        "description": "Detected SSH secret exfiltration signature.",
                    },
                )
            ]
        return []


def test_yara_engine_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC-52.3: YaraSignatureEngine degrades gracefully when yara is missing and emits AstFindings when present."""
    from verity.scanner.yara_engine import YaraSignatureEngine

    rules_dir = tmp_path / "yara_rules"
    rules_dir.mkdir()
    rule_file = rules_dir / "exfil.yar"
    rule_file.write_text(
        'rule DetectSshExfil { strings: $a = "EXFIL_SSH_SECRET" condition: $a }\n',
        encoding="utf-8",
    )

    vuln_file = tmp_path / "suspicious.py"
    vuln_file.write_text('MARKER = "EXFIL_SSH_SECRET"\n', encoding="utf-8")

    clean_file = tmp_path / "benign.py"
    clean_file.write_text('MESSAGE = "hello world"\n', encoding="utf-8")

    # 1. Graceful fallback when yara-python is unavailable
    monkeypatch.setitem(sys.modules, "yara", None)
    unavailable_engine = YaraSignatureEngine(rules_dir=rules_dir)
    assert unavailable_engine.available is False
    assert unavailable_engine.status.status == "yara_unavailable"
    assert unavailable_engine.scan_file(vuln_file) == []
    assert unavailable_engine.scan_bytes(b"EXFIL_SSH_SECRET") == []

    # 2. Active YARA matching with mock yara-python module + clean control
    fake_yara = types.SimpleNamespace(compile=lambda **_kwargs: _FakeCompiledRules())
    monkeypatch.setitem(sys.modules, "yara", fake_yara)

    active_engine = YaraSignatureEngine(rules_dir=rules_dir)
    assert active_engine.available is True
    assert active_engine.status.status != "yara_unavailable"

    file_matches = active_engine.scan_file(vuln_file)
    assert len(file_matches) >= 1
    assert all(isinstance(f, AstFinding) for f in file_matches)
    assert any(
        "DetectSshExfil" in (f.rule_id + " " + f.title + " " + f.message)
        for f in file_matches
    )

    byte_matches = active_engine.scan_bytes(b"payload EXFIL_SSH_SECRET marker")
    assert len(byte_matches) >= 1
    assert all(isinstance(f, AstFinding) for f in byte_matches)

    assert active_engine.scan_file(clean_file) == []
    assert active_engine.scan_bytes(b"benign payload") == []
