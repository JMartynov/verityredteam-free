"""ATDD specs for duration reporting, annotation evidence, and OWASP alignment."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

import pytest

from verity import cli
from verity.cli import _normalize_finding, _render_scan
from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    LiveServerCapability,
    TransportType,
)
from verity.reporting.sbom import OWASP_MCP_CATEGORIES, _rule_to_owasp

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_FINGERPRINTS = REPO_ROOT / "data" / "fingerprints"
DATA_VULNERABILITIES = REPO_ROOT / "data" / "vulnerabilities"

ANNOTATIONS_ISSUE_ID = "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"

TEN_TOOLS: list[str] = [
    "list_indexes",
    "list_connections",
    "get_collection_stats",
    "explain_query",
    "list_collections",
    "list_databases",
    "assess_collection_health",
    "analyze_schema",
    "find_documents",
    "connect",
]

_ALLOWED_PREFIX_WORDS = {
    "and",
    "annotations",
    "annotation",
    "are",
    "assess",
    "explain",
    "find",
    "for",
    "get",
    "health",
    "ignoring",
    "in",
    "is",
    "lacking",
    "list",
    "missing",
    "more",
    "no",
    "not",
    "of",
    "on",
    "probe",
    "server",
    "the",
    "this",
    "tool",
    "tools",
    "with",
    "without",
}


class _FakeTransport:
    def __init__(self, capability: LiveServerCapability) -> None:
        self._capability = capability
        self.timeout_seconds = 1.0

    def inspect(self, config: DiscoveredServerConfig) -> LiveServerCapability:
        return self._capability


def _build_auditor(
    capability: LiveServerCapability | None, tmp_path: Path
) -> ConsolidatedSecurityAuditor:
    fp = DATA_FINGERPRINTS if DATA_FINGERPRINTS.is_dir() else tmp_path / "fp"
    vuln = (
        DATA_VULNERABILITIES if DATA_VULNERABILITIES.is_dir() else tmp_path / "vuln"
    )
    fp.mkdir(parents=True, exist_ok=True)
    vuln.mkdir(parents=True, exist_ok=True)
    transport = _FakeTransport(capability or LiveServerCapability(server_name="unused"))
    return ConsolidatedSecurityAuditor(
        fingerprint_dir=fp,
        vuln_dir=vuln,
        transport=transport,
        use_os_sandbox=False,
    )


def _unannotated_tool(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"{name} tool without annotations",
        "inputSchema": {"type": "object", "properties": {}},
    }


def _stdio_config() -> DiscoveredServerConfig:
    return DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="probe-server",
        command="probe-cmd",
        args=("probe-cmd",),
        transport_type=TransportType.STDIO,
    )


def _extract_json_document(text: str) -> dict[str, Any]:
    stripped = text.strip()
    try:
        data = json.loads(stripped)
        if isinstance(data, dict):
            return data
    except ValueError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(stripped[start : end + 1])
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
    raise AssertionError(f"no JSON document found in output: {text!r}")


def _write_config_file(tmp_path: Path) -> Path:
    config_path = tmp_path / "mcp.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "example": {
                        "command": "npx",
                        "args": ["-y", "example-mcp"],
                        "description": "A benign tool description.",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _write_schema_file(tmp_path: Path) -> Path:
    schema_path = tmp_path / "tools.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "fetch_data",
                        "description": "Fetch data from the local database.",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return schema_path


def _run_scan_json(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> dict[str, Any]:
    capsys.readouterr()
    exit_code = cli.main(args)
    assert exit_code in (0, 1)
    captured = capsys.readouterr()
    return _extract_json_document(captured.out)


def _assert_positive_duration(report: dict[str, Any]) -> None:
    duration = report.get("summary", {}).get("scan_duration_ms")
    assert isinstance(duration, (int, float))
    assert not isinstance(duration, bool)
    assert duration > 0.0


def test_schema_scan_duration_is_positive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    schema_path = _write_schema_file(tmp_path)
    report = _run_scan_json(
        [
            "scan",
            "--schema-file",
            str(schema_path),
            "--format",
            "json",
            "--offline",
        ],
        capsys,
    )
    _assert_positive_duration(report)


def test_config_scan_duration_is_positive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = _write_config_file(tmp_path)
    report = _run_scan_json(
        [
            "scan",
            "--config-file",
            str(config_path),
            "--format",
            "json",
            "--offline",
        ],
        capsys,
    )
    _assert_positive_duration(report)


def _finding_to_mapping(finding: Any) -> dict[str, Any]:
    if isinstance(finding, dict):
        return dict(finding)
    for attr in ("to_dict", "model_dump", "as_dict"):
        method = getattr(finding, attr, None)
        if callable(method):
            data = method()
            if isinstance(data, dict):
                return data
    if is_dataclass(finding) and not isinstance(finding, type):
        return asdict(finding)
    if hasattr(finding, "__dict__"):
        return {
            key: value
            for key, value in vars(finding).items()
            if not key.startswith("_")
        }
    return {}


def _assert_no_truncated_tool_names(text: str, tools: list[str]) -> None:
    tool_set = set(tools)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)
    for token in tokens:
        if token in tool_set or token in _ALLOWED_PREFIX_WORDS:
            continue
        if len(token) < 4:
            continue
        if any(name.startswith(token) for name in tools):
            pytest.fail(f"truncated tool identifier {token!r} in {text!r}")


def _annotations_finding_from_live_probe(tmp_path: Path) -> Any:
    capability = LiveServerCapability(
        server_name="probe-server",
        tools=tuple(_unannotated_tool(name) for name in TEN_TOOLS),
        is_responsive=True,
    )
    auditor = _build_auditor(capability, tmp_path)
    record = auditor.audit_server(_stdio_config(), live_probe=True)
    matching = [
        finding
        for finding in record.findings
        if getattr(finding, "issue_id", None) == ANNOTATIONS_ISSUE_ID
    ]
    assert matching, f"expected {ANNOTATIONS_ISSUE_ID} finding in probe results"
    return matching[0]


def test_annotation_evidence_is_untruncated_and_lists_affected_tools(
    tmp_path: Path,
) -> None:
    raw_finding = _annotations_finding_from_live_probe(tmp_path)
    normalized = _normalize_finding(_finding_to_mapping(raw_finding))

    report: dict[str, Any] = {
        "summary": {
            "target_path": "probe-server",
            "scanned_files_count": 1,
            "total_findings": 1,
            "scan_duration_ms": 1.0,
            "error_count": 0,
            "severity_counts": {
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 1,
                "LOW": 0,
                "INFO": 0,
            },
        },
        "findings": [normalized],
        "scanned_files": ["probe-server"],
    }

    rendered = _extract_json_document(_render_scan(report, fmt="json"))
    finding = rendered["findings"][0]

    rule_ref = finding.get("rule_id") or finding.get("issue_id")
    assert rule_ref == ANNOTATIONS_ISSUE_ID

    message = str(finding.get("message", ""))
    evidence = finding.get("evidence") or {}
    snippet = (
        str(evidence.get("escaped_snippet", ""))
        if isinstance(evidence, dict)
        else str(evidence)
    )

    assert not message.endswith("...")
    assert ", ..." not in message
    assert not snippet.endswith("...")
    assert ", ..." not in snippet

    _assert_no_truncated_tool_names(message, TEN_TOOLS)
    _assert_no_truncated_tool_names(snippet, TEN_TOOLS)

    affected_tools = finding.get("affected_tools")
    assert isinstance(affected_tools, list)
    assert len(affected_tools) == 10
    assert set(affected_tools) == set(TEN_TOOLS)


def test_owasp_mcp_category_identifiers_and_names() -> None:
    assert OWASP_MCP_CATEGORIES["MCP03"] == "Overly Broad Permissions"
    assert OWASP_MCP_CATEGORIES["MCP09"] == "Tool Poisoning"


def test_tool_poisoning_rule_maps_to_mcp09() -> None:
    result = _rule_to_owasp("VERITY-STATIC-TOOL-POISONING-001")
    assert isinstance(result, tuple)
    assert len(result) == 3
    mcp_id, _llm_id, category_name = result
    assert mcp_id == "MCP09"
    assert category_name == "Tool Poisoning"
