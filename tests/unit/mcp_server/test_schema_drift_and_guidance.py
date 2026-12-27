"""Locked ATDD tests for Free MCP schema drift and structured agent guidance (M37 / TASK-85-FREE)."""

from __future__ import annotations

import json
import sys
import threading
import urllib.request
from typing import Any

import pytest

from verity import cli
from verity.fingerprint.matcher import FingerprintMatcher
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.schemas import UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.server import VerityDiscoveryMcpServer, create_http_sse_server
from verity.mcp_server.tools import VerityToolDispatcher
from verity.scanner.dual_path_router import (
    DualPathRouter,
    PathClassification,
    ServerRoutingType,
)
from verity.scanner.readonly_guard import ReadOnlySafetyGuard, SafetyVerdict
from verity.ucp.engine import UnknownCapabilityProfiler


def _make_context() -> ServerContext:
    """Build an empty in-memory ServerContext (no network or on-disk data needed)."""
    return ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())


def _parse_tool_result(resp: dict[str, Any]) -> dict[str, Any]:
    """Decode the JSON text payload emitted by tools/call."""
    content = resp["result"]["content"]
    return json.loads(content[0]["text"])


def _get_tool_schema(name: str) -> dict[str, Any]:
    """Look up a tool schema in UNIFIED_TOOL_DEFINITIONS by name."""
    for tool in UNIFIED_TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    raise AssertionError(f"Tool '{name}' missing from UNIFIED_TOOL_DEFINITIONS")


def _extract_guard_call(action_item: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extract (tool_name, arguments) from a next_recommended_actions entry."""
    tool_name = str(action_item.get("tool_name") or action_item.get("tool") or "")
    raw_args = action_item.get("arguments")
    if isinstance(raw_args, dict):
        return tool_name, raw_args
    args: dict[str, Any] = {}
    if "action" in action_item:
        args["action"] = action_item["action"]
    if isinstance(action_item.get("options"), dict):
        args["options"] = action_item["options"]
    return tool_name, args


def test_schema_matches_handlers(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-37.1: UNIFIED_TOOL_DEFINITIONS exposes all handler actions; Pro actions gate cleanly."""
    oracle_schema = _get_tool_schema("verity_database_oracle")
    oracle_props = oracle_schema["inputSchema"]["properties"]
    oracle_actions = set(oracle_props["action"]["enum"])
    oracle_options = oracle_props["options"]["properties"]

    assert "verify_physical_database" in oracle_actions
    assert "engine" in oracle_options
    assert "session_tenant" in oracle_options
    assert "sql_query" in oracle_options or "query" in oracle_options

    rem_schema = _get_tool_schema("verity_remediation_ops")
    rem_props = rem_schema["inputSchema"]["properties"]
    rem_actions = set(rem_props["action"]["enum"])
    rem_options = rem_props["options"]["properties"]

    assert "generate_safe_parameterized_query" in rem_actions
    assert "sql_query" in rem_options
    assert "dialect" in rem_options
    assert "output_patch_file" in rem_options

    # Negative control: without verity-pro, Pro actions return PRO_FEATURE_REQUIRED
    monkeypatch.delitem(sys.modules, "verity_pro", raising=False)
    server = VerityDiscoveryMcpServer(_make_context())
    server.dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    assert server.dispatcher._remediation_pro_enabled is False

    for tool_name, action_name, options in (
        (
            "verity_database_oracle",
            "verify_physical_database",
            {"engine": "postgres", "sql_query": "SELECT 1", "session_tenant": "tenant-a"},
        ),
        (
            "verity_remediation_ops",
            "generate_safe_parameterized_query",
            {"sql_query": "SELECT * FROM users WHERE id = 1", "dialect": "postgres"},
        ),
    ):
        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": {"action": action_name, "options": options},
                },
            }
        )
        assert resp is not None
        assert resp["result"].get("isError") is True
        payload = _parse_tool_result(resp)
        assert payload["ok"] is False
        assert payload["error"] == "PRO_FEATURE_REQUIRED"
        assert payload["action"] == action_name

    # Free action still succeeds without verity-pro
    free_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "verity_remediation_ops",
                "arguments": {
                    "action": "explain_vulnerability_remediation",
                    "options": {"package_name": "nonexistent-mcp-pkg"},
                },
            },
        }
    )
    assert free_resp is not None
    assert free_resp["result"].get("isError") is False
    free_payload = _parse_tool_result(free_resp)
    assert free_payload["ok"] is True
    assert free_payload["action"] == "explain_vulnerability_remediation"


def test_remediation_dialect_honored(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-37.2: generate_safe_parameterized_query passes options['dialect'] (default 'postgres')."""
    import sqlglot

    recorded_reads: list[str | None] = []
    real_parse = sqlglot.parse

    def _spy_parse(sql: str, read: str | None = None, **kwargs: Any) -> Any:
        recorded_reads.append(read)
        return real_parse(sql, read=read, **kwargs)

    monkeypatch.setattr(sqlglot, "parse", _spy_parse)

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    dispatcher.set_remediation_pro_enabled(True)

    mysql_res = dispatcher.execute_tool(
        "verity_remediation_ops",
        {
            "action": "generate_safe_parameterized_query",
            "options": {
                "sql_query": "SELECT * FROM users WHERE id = 1",
                "dialect": "mysql",
            },
        },
    )
    assert mysql_res["ok"] is True
    assert ":param_1" in mysql_res["safe_query"]
    assert recorded_reads[-1] == "mysql"

    # Paired control: omitting dialect defaults cleanly to "postgres"
    default_res = dispatcher.execute_tool(
        "verity_remediation_ops",
        {
            "action": "generate_safe_parameterized_query",
            "options": {
                "sql_query": "SELECT * FROM users WHERE id = 1",
            },
        },
    )
    assert default_res["ok"] is True
    assert ":param_1" in default_res["safe_query"]
    assert recorded_reads[-1] == "postgres"


def test_dual_path_and_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-37.3: _full_audit_pipeline invokes DualPathRouter once and emits safe next_recommended_actions."""
    sample_tools = [
        {
            "name": "query_customer_records",
            "description": "Query customer database records by SQL filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "customer_id": {"type": "string"},
                },
                "required": ["sql"],
            },
        }
    ]

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    monkeypatch.setattr(
        dispatcher,
        "_discover_mcp_endpoints",
        lambda _opts: {
            "ok": True,
            "is_responsive": True,
            "transport": "stdio",
            "tools_count": len(sample_tools),
            "tools": sample_tools,
            "prompts_count": 0,
            "prompts": [],
            "resources_count": 0,
            "resources": [],
        },
    )

    # Track UnknownCapabilityProfiler.build_unknown_audit_plan invocations
    ucp_calls: list[str] = []
    real_build_plan = UnknownCapabilityProfiler.build_unknown_audit_plan

    @classmethod  # type: ignore[misc]
    def _spy_build_plan(
        cls: type[UnknownCapabilityProfiler],
        server_id: str,
        tools: list[dict[str, Any]],
        **kwargs: Any,
    ) -> Any:
        ucp_calls.append(server_id)
        return real_build_plan(server_id=server_id, tools=tools, **kwargs)

    monkeypatch.setattr(UnknownCapabilityProfiler, "build_unknown_audit_plan", _spy_build_plan)

    # Path B: UNKNOWN routing
    classify_calls: list[str] = []

    def _classify_unknown(
        _self: DualPathRouter,
        server_id: str,
        tools: list[dict[str, Any]],
        name_hint: str | None = None,
        confidence_threshold: float = 0.85,
    ) -> PathClassification:
        classify_calls.append(server_id)
        return PathClassification(
            routing_type=ServerRoutingType.UNKNOWN,
            confidence=0.0,
            summary="No passport match.",
        )

    monkeypatch.setattr(DualPathRouter, "classify_server", _classify_unknown)
    monkeypatch.setattr(
        dispatcher,
        "_fingerprint_mcp_server",
        lambda _opts: {
            "ok": True,
            "matched": False,
            "package_name": None,
            "matched_version": None,
            "confidence_score": 0.0,
        },
    )

    unknown_res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "full_audit",
            "options": {
                "transport": "stdio",
                "command": "custom-mcp-server",
                "name_hint": "custom-mcp-server",
            },
        },
    )
    assert unknown_res["ok"] is True
    assert len(classify_calls) == 1
    assert unknown_res["audit_mode"] == "UNKNOWN_CAPABILITY_PROFILING"
    assert len(ucp_calls) == 1
    unknown_actions = unknown_res.get("next_recommended_actions")
    assert isinstance(unknown_actions, list)
    assert len(unknown_actions) > 0
    for item in unknown_actions:
        assert isinstance(item, dict)
        tool_name, call_args = _extract_guard_call(item)
        assert tool_name
        guard_res = ReadOnlySafetyGuard.check_call(tool_name, call_args, phase="PHASE_1")
        assert guard_res.verdict == SafetyVerdict.PERMITTED

    # Paired control (Path A): KNOWN routing
    classify_calls.clear()

    def _classify_known(
        _self: DualPathRouter,
        server_id: str,
        tools: list[dict[str, Any]],
        name_hint: str | None = None,
        confidence_threshold: float = 0.85,
    ) -> PathClassification:
        classify_calls.append(server_id)
        return PathClassification(
            routing_type=ServerRoutingType.KNOWN,
            confidence=0.98,
            passport_id="@modelcontextprotocol/server-postgres",
            package_name="@modelcontextprotocol/server-postgres",
            matched_version="0.6.2",
            summary="Matched known passport.",
        )

    monkeypatch.setattr(DualPathRouter, "classify_server", _classify_known)
    monkeypatch.setattr(
        dispatcher,
        "_fingerprint_mcp_server",
        lambda _opts: {
            "ok": True,
            "matched": True,
            "package_name": "@modelcontextprotocol/server-postgres",
            "matched_version": "0.6.2",
            "confidence_score": 0.98,
        },
    )
    monkeypatch.setattr(
        dispatcher,
        "_lookup_mcp_vulnerabilities",
        lambda _opts: {
            "is_vulnerable": True,
            "findings": [
                {
                    "advisory_id": "GHSA-test-0001",
                    "summary": "Known test vulnerability",
                    "severity": "HIGH",
                    "cwes": ["CWE-89"],
                }
            ],
            "remediation_guidance": "Upgrade to patched version.",
        },
    )

    known_res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "full_audit",
            "options": {
                "transport": "stdio",
                "command": "server-postgres",
                "name_hint": "@modelcontextprotocol/server-postgres",
            },
        },
    )
    assert known_res["ok"] is True
    assert len(classify_calls) == 1
    assert known_res["audit_mode"] == "KNOWN_PASSPORT"
    known_actions = known_res.get("next_recommended_actions")
    assert isinstance(known_actions, list)
    for item in known_actions:
        assert isinstance(item, dict)
        tool_name, call_args = _extract_guard_call(item)
        assert tool_name
        guard_res = ReadOnlySafetyGuard.check_call(tool_name, call_args, phase="PHASE_1")
        assert guard_res.verdict == SafetyVerdict.PERMITTED


def _fetch_health_tools_count(server: VerityDiscoveryMcpServer) -> int:
    """Start an ephemeral HTTP server and return /health 'tools' count."""
    httpd = create_http_sse_server(host="127.0.0.1", port=0, server=server)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return int(payload["tools"])
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_serve_unified_only() -> None:
    """AC-37.4 / M59: unified_only exposes 5 unified tools, default exposes 3 core tools, legacy_tools=True adds legacy tools."""
    unified_server = VerityDiscoveryMcpServer(_make_context(), unified_only=True)
    unified_list = unified_server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    )
    assert unified_list is not None
    unified_tools = unified_list["result"]["tools"]
    assert len(unified_tools) == 5
    assert [t["name"] for t in unified_tools] == [t["name"] for t in UNIFIED_TOOL_DEFINITIONS]
    assert _fetch_health_tools_count(unified_server) == 5

    # Default (unified_only=False) exposes the 3 core tools (M59 collapse)
    default_server = VerityDiscoveryMcpServer(_make_context())
    default_list = default_server.handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    )
    assert default_list is not None
    default_tools = default_list["result"]["tools"]
    assert len(default_tools) == 3
    assert {t["name"] for t in default_tools} == {
        "verity_scan",
        "verity_policy_check",
        "verity_remediate_preview",
    }
    assert _fetch_health_tools_count(default_server) == 3

    # legacy_tools=True exposes the 3 core tools plus the 5 legacy tool names
    legacy_expected = {
        "verity_scan",
        "verity_policy_check",
        "verity_remediate_preview",
        "audit_and_generate_exploit_plan",
        "discover_client_environment",
        "discover_mcp_endpoints",
        "fingerprint_mcp_server",
        "lookup_mcp_vulnerabilities",
    }
    legacy_server = VerityDiscoveryMcpServer(_make_context(), legacy_tools=True)
    legacy_list = legacy_server.handle_request(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}
    )
    assert legacy_list is not None
    legacy_tools = legacy_list["result"]["tools"]
    assert len(legacy_tools) == len(legacy_expected)
    assert {t["name"] for t in legacy_tools} == legacy_expected
    assert _fetch_health_tools_count(legacy_server) == len(legacy_expected)

    # CLI parser supports --unified-only and --legacy-tools on `verity serve`
    parser = cli.build_parser()
    parsed_unified = parser.parse_args(["serve", "--unified-only"])
    assert parsed_unified.unified_only is True
    parsed_default = parser.parse_args(["serve"])
    assert parsed_default.unified_only is False
