"""Locked ATDD acceptance tests for TASK-77 composite fleet and workstation audit actions."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.discovery.models import ClientType, LiveServerCapability
from verity.discovery.transports.sse import HttpSseDiscoveryTransport
from verity.fingerprint.matcher import FingerprintMatcher
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.lookup.models import LookupResult, VulnerabilityMatch
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.schemas import TOOL_DEFINITIONS, UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.tools import VerityToolDispatcher


def _make_context() -> ServerContext:
    """Build an empty in-memory ServerContext without disk or network I/O."""
    return ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())


def _get_tool_schema(name: str) -> dict[str, Any]:
    """Return the unified tool schema dictionary for ``name``."""
    for tool in UNIFIED_TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    raise AssertionError(f"Tool '{name}' missing from UNIFIED_TOOL_DEFINITIONS")


@dataclass
class _StubMatchResult:
    """Minimal FingerprintMatcher.match return payload for unit tests."""

    matched: bool
    package_name: str | None = None
    matched_version: str | None = None
    purl: str | None = None
    confidence_score: float = 0.0
    match_layer: str = "NONE"
    layer1_exact_match: bool = False
    matched_tool_count: int = 0
    total_observed_tools: int = 0


def _clean_tools() -> tuple[dict[str, Any], ...]:
    """Return benign MCP tool descriptors that trigger zero static findings."""
    return (
        {
            "name": "ping",
            "description": "Return a static health check pong response.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_server_time",
            "description": "Return current UTC server timestamp.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    )


def _risky_tools() -> tuple[dict[str, Any], ...]:
    """Return risky MCP tool descriptors covering SQLi/CWE/BOLA patterns."""
    return (
        {
            "name": "query_user_records",
            "description": "Execute arbitrary SQL query against customer records by user_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "user_id": {"type": "string"},
                },
                "required": ["sql"],
            },
        },
        {
            "name": "run_shell",
            "description": "Run an OS shell command on the server host.",
            "inputSchema": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    )


# ---------------------------------------------------------------------------
# Schema & Tool Count Contracts
# ---------------------------------------------------------------------------


def test_unified_tool_count_and_security_scan_schema_contracts() -> None:
    """Tool counts remain invariant (5 unified / 10 total) and composite schema fields exist."""
    assert len(UNIFIED_TOOL_DEFINITIONS) == 5
    assert len(TOOL_DEFINITIONS) == 10

    schema = _get_tool_schema("verity_security_scan")
    description = str(schema["description"])
    assert "audit_fleet_batch" in description
    assert "scan_workstation_bundle" in description

    props = schema["inputSchema"]["properties"]
    actions = set(props["action"]["enum"])
    assert "audit_fleet_batch" in actions
    assert "scan_workstation_bundle" in actions

    options_props = props["options"]["properties"]
    for key in (
        "target_endpoints",
        "audit_types",
        "timeout_per_target",
        "include_standard_paths",
    ):
        assert key in options_props

    assert options_props["timeout_per_target"]["default"] == 3.0
    assert options_props["include_standard_paths"]["default"] is True


def test_dispatcher_aliases_for_composite_actions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Dispatcher aliases route audit_fleet_batch and scan_workstation_bundle seamlessly."""

    def _fast_inspect(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        return LiveServerCapability(
            server_name=config.server_name,
            tools=_clean_tools(),
            is_responsive=True,
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _fast_inspect)
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    res_verity_fleet = dispatcher.execute_tool(
        "verity_audit_fleet_batch",
        {"target_endpoints": ["http://127.0.0.1:8001/sse"]},
    )
    assert res_verity_fleet["ok"] is True
    assert res_verity_fleet["action"] == "audit_fleet_batch"

    res_plain_fleet = dispatcher.execute_tool(
        "audit_fleet_batch",
        {"options": {"target_endpoints": ["http://127.0.0.1:8001/sse"]}},
    )
    assert res_plain_fleet["ok"] is True
    assert res_plain_fleet["action"] == "audit_fleet_batch"

    res_attr_fleet = dispatcher.verity_audit_fleet_batch(
        target_endpoints=["http://127.0.0.1:8001/sse"]
    )
    assert res_attr_fleet["ok"] is True
    assert res_attr_fleet["action"] == "audit_fleet_batch"

    res_attr_bundle = dispatcher.verity_scan_workstation_bundle(
        sandbox_root=str(tmp_path),
        include_standard_paths=False,
    )
    assert res_attr_bundle["ok"] is True
    assert res_attr_bundle["action"] == "scan_workstation_bundle"

    res_verity_bundle = dispatcher.execute_tool(
        "verity_scan_workstation_bundle",
        {"sandbox_root": str(tmp_path), "include_standard_paths": False},
    )
    assert res_verity_bundle["ok"] is True
    assert res_verity_bundle["action"] == "scan_workstation_bundle"

    res_plain_bundle = dispatcher.execute_tool(
        "scan_workstation_bundle",
        {"options": {"sandbox_root": str(tmp_path), "include_standard_paths": False}},
    )
    assert res_plain_bundle["ok"] is True
    assert res_plain_bundle["action"] == "scan_workstation_bundle"


# ---------------------------------------------------------------------------
# AC-77.1: audit_fleet_batch
# ---------------------------------------------------------------------------


def test_audit_fleet_batch_target_normalization_and_default_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """audit_fleet_batch normalizes URLs, host:port, int ports, and port ranges."""
    probed_urls: list[str] = []

    def _capture_inspect(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        probed_urls.append(str(config.url))
        return LiveServerCapability(
            server_name=config.server_name,
            tools=_clean_tools(),
            is_responsive=True,
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _capture_inspect)
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "audit_fleet_batch",
            "options": {
                "target_endpoints": [
                    "http://127.0.0.1:8001/sse",
                    "localhost:8002",
                    8003,
                    "8004-8006",
                ]
            },
        },
    )

    assert res["ok"] is True
    assert res["action"] == "audit_fleet_batch"
    assert res["timeout_per_target"] == 3.0
    assert res["target_count"] == 6
    assert len(probed_urls) == 6
    assert "http://127.0.0.1:8001/sse" in probed_urls
    assert any("localhost:8002" in u for u in probed_urls)
    for port in (8003, 8004, 8005, 8006):
        assert f"http://127.0.0.1:{port}/sse" in probed_urls


def test_audit_fleet_batch_concurrency_and_timeout_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC-77.1: Concurrent asyncio.gather finishes <0.9s and isolates hanging endpoints."""

    def _timed_inspect(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        url = str(config.url or "")
        if ":8004" in url:
            time.sleep(1.5)
        else:
            time.sleep(0.25)
        return LiveServerCapability(
            server_name=config.server_name,
            tools=_clean_tools(),
            is_responsive=True,
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _timed_inspect)
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    start = time.monotonic()
    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "audit_fleet_batch",
            "options": {
                "target_endpoints": ["8001-8004"],
                "timeout_per_target": 0.45,
            },
        },
    )
    elapsed = time.monotonic() - start

    assert elapsed < 0.9, f"Expected concurrent execution <0.9s, got {elapsed:.2f}s"
    assert res["ok"] is True
    assert res["action"] == "audit_fleet_batch"
    assert res["target_count"] == 4
    assert res["completed_count"] == 3
    assert res["timed_out_count"] == 1
    assert res["unreachable_count"] == 0

    by_target = {str(t.get("url") or t.get("target") or ""): t for t in res["targets"]}
    timeout_targets = [t for t in res["targets"] if t.get("status") == "TIMEOUT"]
    clean_targets = [t for t in res["targets"] if t.get("status") == "CLEAN"]
    assert len(timeout_targets) == 1
    assert len(clean_targets) == 3
    assert any("8004" in k and v.get("status") == "TIMEOUT" for k, v in by_target.items())


def test_audit_fleet_batch_context_reuse_findings_and_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ServerContext matcher/vuln_engine are reused in-memory and findings are collated."""
    ctx = _make_context()

    def _forbid_new_matcher(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("FingerprintMatcher must not be re-instantiated during fleet audit")

    def _forbid_new_vuln_engine(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError(
            "VulnerabilityLookupEngine must not be re-instantiated during fleet audit"
        )

    monkeypatch.setattr(FingerprintMatcher, "__init__", _forbid_new_matcher)
    monkeypatch.setattr(VulnerabilityLookupEngine, "__init__", _forbid_new_vuln_engine)

    match_calls: list[int] = []
    vuln_calls: list[tuple[str, str | None]] = []

    def _mock_match(
        *,
        tools: list[dict[str, Any]],
        prompts: Any = None,
        resources: Any = None,
        server_name_hint: str | None = None,
    ) -> _StubMatchResult:
        match_calls.append(len(tools))
        if any(t.get("name") == "query_user_records" for t in tools):
            return _StubMatchResult(
                matched=True,
                package_name="vulnerable-mcp-db",
                matched_version="0.9.0",
                purl="pkg:pypi/vulnerable-mcp-db@0.9.0",
                confidence_score=0.98,
                match_layer="LAYER1_EXACT",
                layer1_exact_match=True,
                matched_tool_count=len(tools),
                total_observed_tools=len(tools),
            )
        return _StubMatchResult(matched=False, total_observed_tools=len(tools))

    def _mock_query(identifier: str, version: str | None = None) -> LookupResult:
        vuln_calls.append((identifier, version))
        return LookupResult(
            queried_identifier=identifier,
            queried_version=version,
            package_name=identifier,
            is_vulnerable=True,
            max_severity="HIGH",
            max_cvss_score=8.2,
            vulnerabilities=[
                VulnerabilityMatch(
                    vulnerability_id="OSV-2026-0077",
                    summary="SQL injection in query_user_records",
                    details="Unsanitized SQL parameter in vulnerable-mcp-db.",
                    package_name=identifier,
                    ecosystem="PyPI",
                    aliases=("CVE-2026-7701",),
                    severity="HIGH",
                    cvss_score=8.2,
                    cwe_ids=("CWE-89",),
                    vulnerable_tools=("query_user_records",),
                    fixed="1.0.0",
                )
            ],
        )

    monkeypatch.setattr(ctx.matcher, "match", _mock_match)
    monkeypatch.setattr(ctx.vuln_engine, "query", _mock_query)

    def _inspect_mixed(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        url = str(config.url or "")
        if ":8001" in url:
            return LiveServerCapability(
                server_name="risky-target",
                tools=_risky_tools(),
                is_responsive=True,
            )
        if ":8002" in url:
            return LiveServerCapability(
                server_name="clean-target",
                tools=_clean_tools(),
                is_responsive=True,
            )
        return LiveServerCapability(
            server_name="dead-target",
            is_responsive=False,
            error_message="Connection refused",
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _inspect_mixed)
    dispatcher = VerityToolDispatcher(ctx, load_plugins=False)

    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "audit_fleet_batch",
            "options": {
                "target_endpoints": [8001, 8002, 8003],
                "audit_types": ["bola", "schema_drift", "cwe_eval"],
            },
        },
    )

    assert res["ok"] is True
    assert res["action"] == "audit_fleet_batch"
    assert res["audit_types"] == ["bola", "schema_drift", "cwe_eval"]
    assert res["target_count"] == 3
    assert res["unreachable_count"] == 1
    assert res["gate_passed"] is False
    assert len(match_calls) == 2
    assert ("vulnerable-mcp-db", "0.9.0") in vuln_calls
    assert len(res["findings"]) >= 1
    assert len(res["fingerprints"]) >= 1
    assert len(res["vulnerabilities"]) >= 1

    statuses = [t.get("status") for t in res["targets"]]
    assert "VULNERABLE" in statuses
    assert "CLEAN" in statuses
    assert "UNREACHABLE" in statuses


def test_audit_fleet_batch_event_loop_safety(monkeypatch: pytest.MonkeyPatch) -> None:
    """Calling sync execute_tool(audit_fleet_batch) inside a running event loop succeeds."""

    def _fast_inspect(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        return LiveServerCapability(
            server_name=config.server_name,
            tools=_clean_tools(),
            is_responsive=True,
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _fast_inspect)
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    async def _invoke_inside_running_loop() -> dict[str, Any]:
        return dispatcher.execute_tool(
            "verity_security_scan",
            {
                "action": "audit_fleet_batch",
                "options": {"target_endpoints": [8001, 8002]},
            },
        )

    res = asyncio.run(_invoke_inside_running_loop())
    assert res["ok"] is True
    assert res["action"] == "audit_fleet_batch"
    assert res["target_count"] == 2


def test_audit_fleet_batch_benign_control(monkeypatch: pytest.MonkeyPatch) -> None:
    """Paired benign control: clean endpoints yield 0 findings and gate_passed=True."""

    def _clean_inspect(self: HttpSseDiscoveryTransport, config: Any) -> LiveServerCapability:
        return LiveServerCapability(
            server_name=config.server_name,
            tools=_clean_tools(),
            is_responsive=True,
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", _clean_inspect)
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "audit_fleet_batch",
            "options": {"target_endpoints": ["8001-8003"]},
        },
    )

    assert res["ok"] is True
    assert res["action"] == "audit_fleet_batch"
    assert res["findings"] == []
    assert res["gate_passed"] is True
    assert res["target_count"] == 3
    assert all(t.get("status") == "CLEAN" for t in res["targets"])


# ---------------------------------------------------------------------------
# AC-77.2: scan_workstation_bundle
# ---------------------------------------------------------------------------


def test_scan_workstation_bundle_recursive_secrets_canary_and_permissions(
    tmp_path: Path,
) -> None:
    """AC-77.2: Single-pass recursive scan detects secrets, canary marker, and 0644 permissions."""
    canary_secret = "sk-ant-" + "CANARY_SECRET_77"
    gh_secret = "ghp_" + ("A" * 36)
    openai_secret = "sk-proj-" + "testvalue1234567890abcdef"
    aws_secret = "AKIA" + "IOSFODNN7EXAMPLE"
    windsurf_secret = "ghp_" + ("B" * 36)
    yaml_secret = "sk-proj-" + "yamlsecretvalue1234567890"

    files_to_seed: list[tuple[Path, str]] = [
        (
            tmp_path / "claude_desktop_config.json",
            json.dumps(
                {
                    "mcpServers": {
                        "anthropic-helper": {
                            "command": "npx",
                            "args": ["-y", "mcp-anthropic"],
                            "env": {"ANTHROPIC_API_KEY": canary_secret},
                        }
                    }
                }
            ),
        ),
        (
            tmp_path / "home" / ".config" / "Claude" / "claude_desktop_config.json",
            json.dumps(
                {
                    "mcpServers": {
                        "github-server": {
                            "command": "npx",
                            "args": ["-y", "@modelcontextprotocol/server-github"],
                            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": gh_secret},
                        }
                    }
                }
            ),
        ),
        (
            tmp_path / "workspace" / ".cursor" / "mcp.json",
            json.dumps(
                {
                    "mcpServers": {
                        "openai-tools": {
                            "command": "python",
                            "args": ["-m", "openai_mcp"],
                            "env": {"OPENAI_API_KEY": openai_secret},
                        }
                    }
                }
            ),
        ),
        (
            tmp_path / "home" / ".config" / "Code" / "User" / "settings.json",
            json.dumps(
                {
                    "mcp.servers": {
                        "aws-tools": {
                            "command": "uvx",
                            "args": ["aws-mcp"],
                            "env": {"AWS_ACCESS_KEY_ID": aws_secret},
                        }
                    }
                }
            ),
        ),
        (
            tmp_path / "home" / ".codeium" / "windsurf" / "mcp_config.json",
            json.dumps(
                {
                    "mcpServers": {
                        "windsurf-git": {
                            "command": "npx",
                            "args": ["-y", "git-mcp"],
                            "env": {"GH_TOKEN": windsurf_secret},
                        }
                    }
                }
            ),
        ),
        (
            tmp_path / "workspace" / "mcp_servers.yaml",
            (
                "mcpServers:\n"
                "  yaml-agent:\n"
                "    command: python\n"
                "    env:\n"
                f"      OPENAI_API_KEY: {yaml_secret}\n"
            ),
        ),
    ]

    for path, content in files_to_seed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o644)

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "scan_workstation_bundle",
            "options": {
                "sandbox_root": str(tmp_path),
                "include_standard_paths": False,
            },
        },
    )

    assert res["ok"] is True
    assert res["action"] == "scan_workstation_bundle"
    assert res["status"] == "VULNERABLE"
    assert res["gate_passed"] is False

    inspected_files = res["inspected_files"]
    assert isinstance(inspected_files, list)
    assert len(inspected_files) >= 6
    assert any(entry.get("file_permissions") == "0644" for entry in inspected_files)

    assert res["secret_findings_count"] >= 6
    assert res["permission_findings_count"] >= 6

    rule_ids = {f.get("rule_id") for f in res["findings"]}
    assert "SEC-STATIC-SECRET-IN-CONFIG" in rule_ids
    assert "SEC-CONFIG-PERMISSIVE-FILE-MODE" in rule_ids

    serialized = json.dumps(res)
    for raw_secret in (
        canary_secret,
        gh_secret,
        openai_secret,
        aws_secret,
        windsurf_secret,
        yaml_secret,
    ):
        assert raw_secret not in serialized

    assert '"canary_marker": "CANARY_SECRET_77"' in serialized


def test_scan_workstation_bundle_standard_paths_isolation_and_discovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """sandbox_root isolates host paths unless include_standard_paths=True or sandbox_root omitted."""
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir(parents=True)
    sandbox_cfg = sandbox_dir / "claude_desktop_config.json"
    sandbox_cfg.write_text(
        json.dumps({"mcpServers": {"safe": {"command": "echo", "env": {"TOKEN": "${TOKEN}"}}}}),
        encoding="utf-8",
    )
    sandbox_cfg.chmod(0o600)

    host_dir = tmp_path / "fake_host"
    host_claude = host_dir / "claude_desktop_config.json"
    host_cursor = host_dir / ".cursor" / "mcp.json"
    host_vscode = host_dir / "Code" / "settings.json"
    host_windsurf = host_dir / "windsurf" / "mcp_config.json"
    host_secret = "ghp_" + ("C" * 36)

    for idx, p in enumerate((host_claude, host_cursor, host_vscode, host_windsurf)):
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "mcpServers": {
                f"srv-{idx}": {
                    "command": "npx",
                    "env": {"GITHUB_TOKEN": host_secret if idx == 0 else "${OK}"},
                }
            }
        }
        p.write_text(json.dumps(payload), encoding="utf-8")
        p.chmod(0o644)

    def _mock_standard_paths(
        cls: type[MultiClientConfigScanner],
        base_home: str | Path | None = None,
        sandbox_root: str | Path | None = None,
    ) -> dict[ClientType, list[Path]]:
        if sandbox_root:
            return {
                ClientType.CLAUDE_DESKTOP: [sandbox_cfg],
            }
        return {
            ClientType.CLAUDE_DESKTOP: [host_claude],
            ClientType.CURSOR: [host_cursor],
            ClientType.VSCODE: [host_vscode],
            ClientType.WINDSURF: [host_windsurf],
        }

    monkeypatch.setattr(
        MultiClientConfigScanner,
        "get_standard_client_paths",
        classmethod(_mock_standard_paths),
    )

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)

    # 1. sandbox_root set without include_standard_paths must NOT leak host files
    isolated_res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "scan_workstation_bundle",
            "options": {"sandbox_root": str(sandbox_dir)},
        },
    )
    assert isolated_res["ok"] is True
    assert isolated_res["status"] == "CLEAN"
    assert isolated_res["findings"] == []
    assert "fake_host" not in json.dumps(isolated_res)

    # 2. sandbox_root omitted discovers mocked standard Claude/Cursor/VS Code/Windsurf paths
    standard_res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "scan_workstation_bundle",
            "options": {},
        },
    )
    assert standard_res["ok"] is True
    assert standard_res["status"] == "VULNERABLE"
    assert len(standard_res["inspected_files"]) >= 4
    assert host_secret not in json.dumps(standard_res)
    families = {str(f).lower() for f in standard_res["inspected_client_families"]}
    assert any("claude" in f for f in families)
    assert any("cursor" in f for f in families)
    assert any("vscode" in f for f in families)
    assert any("windsurf" in f for f in families)


def test_scan_workstation_bundle_benign_control(tmp_path: Path) -> None:
    """Paired benign control: env var refs with 0600 mode produce 0 findings and CLEAN."""
    cfg1 = tmp_path / "claude_desktop_config.json"
    cfg1.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    cfg1.chmod(0o600)

    cfg2 = tmp_path / "workspace" / ".cursor" / "mcp.json"
    cfg2.parent.mkdir(parents=True, exist_ok=True)
    cfg2.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "openai": {
                        "command": "python",
                        "env": {"OPENAI_API_KEY": "$OPENAI_API_KEY"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    cfg2.chmod(0o600)

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    res = dispatcher.execute_tool(
        "verity_security_scan",
        {
            "action": "scan_workstation_bundle",
            "options": {
                "sandbox_root": str(tmp_path),
                "include_standard_paths": False,
            },
        },
    )

    assert res["ok"] is True
    assert res["action"] == "scan_workstation_bundle"
    assert res["findings"] == []
    assert res["secret_findings_count"] == 0
    assert res["permission_findings_count"] == 0
    assert res["status"] == "CLEAN"
    assert res["gate_passed"] is True
