"""FastMCP-compatible MCP Security Auditor Server for Verity Red Team."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable
    from http.server import ThreadingHTTPServer

from verity import __version__
from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import ClientType, DiscoveredServerConfig, TransportType
from verity.discovery.transports.stdio import StdioDiscoveryTransport
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.mcp_server.auth import resolve_mcp_auth_token
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.fsm.store import SessionStore
from verity.mcp_server.fsm.tools import (
    WORKFLOW_TOOL_DEFINITIONS,
    WORKFLOW_TOOL_NAMES,
    execute_workflow_tool,
)
from verity.mcp_server.schemas import (
    CORE_TOOL_DEFINITIONS,
    DB_PROFILE_TOOL_DEFINITIONS,
    LEGACY_TOOL_DEFINITIONS,
    PRO_REMEDIATE_APPLY_TOOL_DEFINITION,
    PROMPT_DEFINITIONS,
    get_prompt_messages,
)
from verity.mcp_server.stream_logger import append_tool_call_log as _append_tool_call_log
from verity.mcp_server.tools import (
    UNIFIED_TOOL_DEFINITIONS,
    VerityToolDispatcher,
)

logger = logging.getLogger("verity.mcp_server")

MCP_TOOL_NAMES: frozenset[str] = frozenset(
    tool["name"] for tool in UNIFIED_TOOL_DEFINITIONS
)


def _load_mcp_modules_config(cwd: Path | None = None) -> dict[str, Any]:
    """Read the ``[mcp.modules]`` table from ``verity.toml`` if present."""
    base = Path(cwd) if cwd is not None else Path.cwd()
    config_path = base / "verity.toml"
    if not config_path.is_file():
        return {}
    try:
        import tomllib
    except ImportError:  # pragma: no cover - Python < 3.11
        return {}
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    mcp_section = data.get("mcp")
    if not isinstance(mcp_section, dict):
        return {}
    modules = mcp_section.get("modules")
    if not isinstance(modules, dict):
        return {}
    return dict(modules)


class VerityDiscoveryMcpServer:
    """JSON-RPC MCP Server instance handling requests via tool dispatcher."""

    def __init__(
        self,
        context: ServerContext,
        unified_only: bool = False,
        enable_workflow_fsm: bool = False,
        legacy_tools: bool = False,
        profile: str | None = None,
    ) -> None:
        self.context = context
        self.unified_only = unified_only
        self.enable_workflow_fsm = enable_workflow_fsm
        self.legacy_tools = legacy_tools
        self.profile = profile
        self.dispatcher = VerityToolDispatcher(context)
        self.has_pro = (
            getattr(self.dispatcher, "_remediate_apply_provider", None) is not None
        )
        self.db_enabled = (profile == "db") or bool(
            _load_mcp_modules_config().get("database", False)
        )
        self._workflow_store: SessionStore | None = (
            SessionStore() if enable_workflow_fsm else None
        )

    def tool_definitions(self) -> list[dict[str, Any]]:
        """Return the deterministic tool surface for this server instance."""
        if self.unified_only:
            defs = list(UNIFIED_TOOL_DEFINITIONS)
        else:
            defs = list(CORE_TOOL_DEFINITIONS)
            if self.has_pro:
                defs.append(PRO_REMEDIATE_APPLY_TOOL_DEFINITION)
            if self.db_enabled:
                defs.extend(DB_PROFILE_TOOL_DEFINITIONS)
            if self.legacy_tools:
                defs.extend(LEGACY_TOOL_DEFINITIONS)
        if self.enable_workflow_fsm:
            defs.extend(WORKFLOW_TOOL_DEFINITIONS)
        return defs

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Dispatch JSON-RPC request to tools."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params", {})

        # Ignore JSON-RPC notifications (no id or notification method - do not reply)
        if method.startswith("notifications/") or method == "initialized" or "id" not in request:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "verity-discovery-security-mcp-server",
                        "version": __version__,
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.tool_definitions()},
            }

        if method == "prompts/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"prompts": list(PROMPT_DEFINITIONS)},
            }

        if method == "prompts/get":
            prompt_name = params.get("name", "")
            prompt_args = params.get("arguments") or {}
            prompt_result = get_prompt_messages(prompt_name, prompt_args)
            if prompt_result is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"Unknown prompt: '{prompt_name}'",
                    },
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": prompt_result}

        if method == "tools/call":
            tool_name = params.get("name", "")
            args = params.get("arguments", {})

            if (
                self.enable_workflow_fsm
                and isinstance(tool_name, str)
                and tool_name in WORKFLOW_TOOL_NAMES
            ):
                wf_res = execute_workflow_tool(
                    tool_name, args, store=self._workflow_store
                )
                wf_error = isinstance(wf_res, dict) and (
                    bool(wf_res.get("is_error"))
                    or wf_res.get("ok") is False
                    or "error" in wf_res
                )
                _append_tool_call_log(tool_name, args, wf_res)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(wf_res, indent=2)}
                        ],
                        "isError": wf_error,
                    },
                }

            res = self.dispatcher.execute_tool(tool_name, args)
            if (
                isinstance(res, dict)
                and res.get("ok") is False
                and f"Unknown tool: '{tool_name}'" == res.get("error")
            ):
                # Check legacy handle_jsonrpc_request fallback
                legacy = handle_jsonrpc_request(request)
                if "result" in legacy:
                    return legacy
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Tool '{tool_name}' not found"},
                }
            is_error = isinstance(res, dict) and (res.get("ok") is False or "error" in res)
            _append_tool_call_log(tool_name, args, res)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    "isError": is_error,
                },
            }

        return handle_jsonrpc_request(request)


def audit_target_mcp(
    target: str,
    transport_type: str = "stdio",
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    live_probe: bool = True,
    fingerprint_dir: str = "data/fingerprints",
    vuln_dir: str = "data/vulnerabilities",
) -> dict[str, Any]:
    """Audit a target MCP server by URL, package name, or command.

    Args:
        target: Target URL ('http://localhost:3000/sse') or command ('mcp-remote@0.0.8').
        transport_type: Transport type ('stdio', 'sse', 'http').
        args: Optional list of CLI arguments for stdio command.
        env: Optional environment variables dictionary.
        live_probe: Whether to dynamically probe live MCP capabilities.
        fingerprint_dir: Local or snapshot directory for passports.
        vuln_dir: Local or snapshot directory for OSV vulnerabilities.

    Returns:
        Structured audit report with matched package, confidence, CVE findings, and advice.
    """
    is_sse = "http" in target or transport_type.lower() == "sse"
    t_type = TransportType.SSE if is_sse else TransportType.STDIO
    url = target if t_type == TransportType.SSE else None
    cmd = None if t_type == TransportType.SSE else target

    final_args = list(args or [])
    if cmd and " " in cmd and not final_args:
        parts = cmd.split()
        cmd = parts[0]
        final_args = parts[1:]
    elif cmd and not final_args:
        final_args = [cmd]

    if not (" " in target or "/" in target):
        server_name = target
    elif "/" in target:
        server_name = Path(target).stem
    else:
        server_name = target.split()[0]

    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name=server_name,
        command=cmd,
        args=tuple(final_args),
        env=env or {},
        transport_type=t_type,
        url=url,
    )

    from verity.discovery.transports.sse import HttpSseDiscoveryTransport

    transport = (
        HttpSseDiscoveryTransport(timeout_seconds=8.0)
        if t_type == TransportType.SSE
        else StdioDiscoveryTransport(timeout_seconds=8.0)
    )


    auditor = ConsolidatedSecurityAuditor(
        fingerprint_dir=fingerprint_dir,
        vuln_dir=vuln_dir,
        transport=transport,
    )
    record = auditor.audit_server(
        config,
        live_probe=live_probe and (url is not None or cmd is not None),
    )
    return record.to_dict()




def lookup_vulnerabilities(
    package_name: str,
    version: str | None = None,
    vuln_dir: str = "data/vulnerabilities",
) -> dict[str, Any]:
    """Query known OSV security advisories for an MCP package name and version."""
    engine = VulnerabilityLookupEngine.from_auto(vuln_dir)
    res = engine.query(identifier=package_name, version=version)
    return res.to_dict()


def fingerprint_target(
    tools: list[dict[str, Any]],
    prompts: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
    name_hint: str | None = None,
    fingerprint_dir: str = "data/fingerprints",
) -> dict[str, Any]:
    """Match exposed MCP tools, prompts, and resources against 3,903+ passports."""
    from verity.discovery.matcher import HybridDiscoveryMatcher
    from verity.discovery.models import ClientType, DiscoveredServerConfig, LiveServerCapability

    matcher = HybridDiscoveryMatcher(fingerprint_dir)
    live_cap = LiveServerCapability(
        server_name=name_hint or "target-mcp",
        tools=tuple(tools or []),
        prompts=tuple(prompts or []),
        resources=tuple(resources or []),
        is_responsive=True,
    )
    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name=name_hint or "target-mcp",
    )
    match_res = matcher.match_live_capability(live_cap, config)
    return match_res.to_dict()


def scan_environment(
    custom_schemas: dict[str, list[dict[str, Any]]] | None = None,
    scan_dirs: list[str] | None = None,
    fingerprint_dir: str = "data/fingerprints",
    vuln_dir: str = "data/vulnerabilities",
) -> dict[str, Any]:
    """Scan all configured MCP servers across client directories and/or custom schemas.

    Audits all discovered tool contracts, matches tri-layer passports, and correlates OSV CVEs.
    """
    from verity.fingerprint.matcher import FingerprintMatcher
    from verity.lookup.engine import VulnerabilityLookupEngine

    matcher = FingerprintMatcher()
    matcher.load_auto(Path(fingerprint_dir))
    vuln_engine = VulnerabilityLookupEngine.from_auto(Path(vuln_dir))

    # Candidate directories to scan
    default_dirs = [
        Path("/root/.gemini/antigravity/mcp"),
        Path.home() / ".gemini" / "antigravity" / "mcp",
    ]
    if scan_dirs is not None:
        candidate_paths = [Path(p) for p in scan_dirs]
    else:
        candidate_paths = [p for p in default_dirs if p.is_dir()]

    discovered_servers: dict[str, list[dict[str, Any]]] = {}

    # 1. Gather schemas from directories
    for base_dir in candidate_paths:
        if not base_dir.is_dir():
            continue
        for server_dir in base_dir.iterdir():
            if server_dir.is_dir() and not server_dir.name.startswith("."):
                server_name = server_dir.name
                tools: list[dict[str, Any]] = []
                for json_file in server_dir.glob("*.json"):
                    try:
                        data = json.loads(json_file.read_text(encoding="utf-8"))
                        if isinstance(data, dict):
                            tools.append(data)
                    except Exception:
                        pass
                if tools:
                    discovered_servers[server_name] = tools

    # 2. Add any custom schemas provided directly
    if custom_schemas:
        for s_name, s_tools in custom_schemas.items():
            discovered_servers[s_name] = s_tools

    results: list[dict[str, Any]] = []
    has_critical = False
    has_high = False

    for server_name, tools in discovered_servers.items():
        fp_res = matcher.match(tools=tools, server_name_hint=server_name)
        pkg_to_query = (
            fp_res.package_name
            if fp_res.matched and fp_res.package_name
            else server_name
        )
        ver_to_query = fp_res.matched_version if fp_res.matched else None

        vuln_res = vuln_engine.query(identifier=pkg_to_query, version=ver_to_query)

        findings: list[dict[str, Any]] = []
        highest_severity = "CLEAN"

        if vuln_res.is_vulnerable:
            highest_severity = vuln_res.max_severity
            if highest_severity == "CRITICAL":
                has_critical = True
            elif highest_severity == "HIGH":
                has_high = True

            for v in vuln_res.vulnerabilities:
                findings.append({
                    "advisory_id": v.vulnerability_id,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "cwe_ids": list(v.cwe_ids),
                    "vulnerable_tools": list(v.vulnerable_tools),
                    "summary": v.summary,
                    "details": v.details,
                    "remediation": v.remediation_guidance,
                })

        upgrade_advice = None
        if vuln_res.upgrade_advice:
            upgrade_advice = vuln_res.upgrade_advice.to_dict()

        results.append({
            "server_name": server_name,
            "tool_count": len(tools),
            "matched_passport": fp_res.package_name,
            "matched_version": fp_res.matched_version,
            "confidence_score": round(fp_res.confidence_score * 100, 1),
            "match_layer": fp_res.match_layer,
            "highest_severity": highest_severity,
            "is_vulnerable": vuln_res.is_vulnerable,
            "findings_count": len(findings),
            "findings": findings,
            "upgrade_advice": upgrade_advice,
        })

    if has_critical:
        overall_risk = "CRITICAL"
    elif has_high:
        overall_risk = "HIGH"
    elif results:
        overall_risk = "CLEAN"
    else:
        overall_risk = "UNKNOWN"

    return {

        "status": "ok",
        "total_servers": len(results),
        "overall_risk": overall_risk,
        "servers": results,
    }


def health_check() -> dict[str, Any]:
    """Verify health and readiness of the Verity MCP Auditor server."""
    return {
        "status": "healthy",
        "service": "verity-mcp-auditor",
        "version": __version__,
        "capabilities": [
            "verity_scan_environment",
            "verity_audit_target",
            "verity_fingerprint_target",
            "verity_lookup_vulnerabilities",
            "verity_health_check",
        ],
    }


def handle_jsonrpc_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a standard MCP JSON-RPC protocol message."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params", {})

    # Ignore JSON-RPC notifications (no id or notification method - do not reply)
    if method.startswith("notifications/") or method == "initialized" or "id" not in request:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "verity-mcp-auditor",
                    "version": __version__,
                },
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "verity_scan_environment",
                        "description": (
                            "Scan and audit all configured MCP servers across client "
                            "environment directories or custom schemas."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "custom_schemas": {
                                    "type": "object",
                                    "description": (
                                        "Optional mapping of server names to lists of tool schemas."
                                    ),
                                },
                                "scan_dirs": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": (
                                        "Optional list of directories to scan for MCP servers."
                                    ),
                                },
                            },
                        },
                    },
                    {
                        "name": "verity_audit_target",
                        "description": (
                            "Audit an MCP server (by URL, command, or package) to fingerprint "
                            "its contract and detect known CVEs."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "target": {
                                    "type": "string",
                                    "description": (
                                        "Target MCP URL ('http://localhost:3000/sse') "
                                        "or package ('mcp-remote@0.0.8')."
                                    ),
                                },
                                "transport_type": {
                                    "type": "string",
                                    "description": "Transport type: 'stdio', 'sse', or 'http'.",
                                    "default": "stdio",
                                },
                                "live_probe": {
                                    "type": "boolean",
                                    "description": (
                                        "Whether to dynamically query live tools and capabilities."
                                    ),
                                    "default": True,
                                },
                            },
                            "required": ["target"],
                        },
                    },
                    {
                        "name": "verity_fingerprint_target",
                        "description": (
                            "Match exposed MCP tools and schemas against 3,903+ "
                            "passport signatures."
                        ),


                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "tools": {
                                    "type": "array",
                                    "items": {"type": "object"},
                                    "description": "List of discovered MCP tool schemas.",
                                },
                                "prompts": {
                                    "type": "array",
                                    "items": {"type": "object"},
                                    "description": "Optional list of prompt templates.",
                                },
                                "resources": {
                                    "type": "array",
                                    "items": {"type": "object"},
                                    "description": "Optional list of resource templates.",
                                },
                                "name_hint": {
                                    "type": "string",
                                    "description": "Optional name hint for target server.",
                                },
                            },
                            "required": ["tools"],
                        },
                    },
                    {
                        "name": "verity_lookup_vulnerabilities",
                        "description": (
                            "Lookup known OSV security advisories for an MCP package."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "package_name": {
                                    "type": "string",
                                    "description": (
                                        "MCP package name ('mcp-remote' or 'server-postgres')."
                                    ),
                                },
                                "version": {
                                    "type": "string",
                                    "description": "Optional package version.",
                                },
                            },
                            "required": ["package_name"],
                        },
                    },
                    {
                        "name": "verity_health_check",
                        "description": "Check the health and readiness of the Verity MCP Auditor.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]

            },
        }

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments", {})

        try:
            if tool_name == "verity_scan_environment":
                res = scan_environment(
                    custom_schemas=args.get("custom_schemas"),
                    scan_dirs=args.get("scan_dirs"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}]
                    },
                }

            if tool_name == "verity_audit_target":
                res = audit_target_mcp(
                    target=args.get("target", ""),
                    transport_type=args.get("transport_type", "stdio"),
                    live_probe=args.get("live_probe", True),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}]
                    },
                }

            if tool_name == "verity_fingerprint_target":
                res = fingerprint_target(
                    tools=args.get("tools", []),
                    prompts=args.get("prompts"),
                    resources=args.get("resources"),
                    name_hint=args.get("name_hint"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}]
                    },
                }

            if tool_name == "verity_lookup_vulnerabilities":
                res = lookup_vulnerabilities(
                    package_name=args.get("package_name", ""),
                    version=args.get("version"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}]
                    },
                }

            if tool_name == "verity_health_check":
                res = health_check()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}]
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Tool '{tool_name}' not found"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method '{method}' not supported"},
    }


def run_stdio_server(
    server: VerityDiscoveryMcpServer | None = None,
    unified_only: bool = False,
    enable_workflow_fsm: bool = False,
    legacy_tools: bool = False,
    profile: str | None = None,
) -> None:
    """Run MCP server in standard I/O (stdio) JSON-RPC mode."""
    import sys

    from verity.mcp_server.bootstrap import initialize_server_context

    if server is None:
        context = initialize_server_context()
        server = VerityDiscoveryMcpServer(
            context,
            unified_only=unified_only,
            enable_workflow_fsm=enable_workflow_fsm,
            legacy_tools=legacy_tools,
            profile=profile,
        )

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = server.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()


def create_http_sse_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    server: VerityDiscoveryMcpServer | None = None,
    unified_only: bool = False,
    enable_workflow_fsm: bool = False,
    legacy_tools: bool = False,
    profile: str | None = None,
    auth_token: str | None = None,
) -> ThreadingHTTPServer:
    """Factory creating configured ThreadingHTTPServer for MCP SSE/HTTP JSON-RPC."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from verity.mcp_server.bootstrap import initialize_server_context

    if server is None:
        context = initialize_server_context()
        server = VerityDiscoveryMcpServer(
            context,
            unified_only=unified_only,
            enable_workflow_fsm=enable_workflow_fsm,
            legacy_tools=legacy_tools,
            profile=profile,
        )

    import secrets

    resolved_token = resolve_mcp_auth_token(auth_token)
    origin_state: dict[str, Any] = {"port": port, "token": resolved_token}

    def _origin_allowed(origin: str | None) -> bool:
        """Return True when ``origin`` is absent or a loopback origin."""
        if not origin:
            return True
        allowed = {
            f"http://127.0.0.1:{origin_state['port']}",
            f"http://localhost:{origin_state['port']}",
            f"http://[::1]:{origin_state['port']}",
            "http://127.0.0.1",
            "http://localhost",
        }
        return origin.rstrip("/") in allowed

    def _active_tool_count() -> int:
        """Return the tools/list size, honoring the server's ``unified_only`` mode."""
        defs = getattr(server, "tool_definitions", None)
        if callable(defs):
            return len(defs())
        base = (
            len(UNIFIED_TOOL_DEFINITIONS)
            if getattr(server, "unified_only", False)
            else len(CORE_TOOL_DEFINITIONS)
        )
        if getattr(server, "enable_workflow_fsm", False):
            base += len(WORKFLOW_TOOL_DEFINITIONS)
        return base

    class McpHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass  # Suppress default noisy stderr logging

        def _cors_origin(self) -> str | None:
            origin = self.headers.get("Origin")
            if origin and _origin_allowed(origin):
                return origin
            return None

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            origin = self._cors_origin()
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def _reject(self, status: int) -> None:
            body = json.dumps({"ok": False, "status": status}).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if not _origin_allowed(self.headers.get("Origin")):
                self._reject(403)
                return
            if self.path in ("/health", "/healthz"):
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "status": "healthy",
                        "server": "verity-mcp-auditor",
                        "tools": _active_tool_count(),
                    },
                )
            elif self.path in ("/sse", "/events"):
                host_header = self.headers.get("Host") or (
                    f"127.0.0.1:{origin_state['port']}"
                )
                host_only = host_header
                if host_only.startswith("["):
                    end = host_only.find("]")
                    if end != -1:
                        host_only = host_only[: end + 1]
                elif ":" in host_only:
                    host_only = host_only.split(":", 1)[0]
                bind_host = str(host).lower()
                if bind_host.startswith("[") and bind_host.endswith("]"):
                    bind_host = bind_host[1:-1]
                allowed_hosts = {
                    "127.0.0.1",
                    "localhost",
                    "[::1]",
                    "::1",
                    bind_host,
                }
                if host_only.lower() not in allowed_hosts:
                    self._reject(400)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                origin = self._cors_origin()
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.end_headers()
                client_host = host_header
                endpoint_event = f"event: endpoint\ndata: http://{client_host}/messages\n\n"
                self.wfile.write(endpoint_event.encode("utf-8"))
                self.wfile.flush()
                try:
                    import time

                    while True:
                        time.sleep(15)
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, Exception):
                    pass
            else:
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "server": "verity-mcp-auditor",
                        "tools": _active_tool_count(),
                    },
                )

        def do_POST(self) -> None:
            if not _origin_allowed(self.headers.get("Origin")):
                self._reject(403)
                return
            auth_header = self.headers.get("Authorization") or ""
            expected = f"Bearer {origin_state['token']}"
            if not secrets.compare_digest(auth_header, expected):
                self._reject(401)
                return
            content_len_header = self.headers.get("Content-Length", "0")
            try:
                content_len = int(content_len_header)
            except (TypeError, ValueError):
                self._reject(400)
                return
            if content_len < 0:
                self._reject(400)
                return
            if content_len > 10 * 1024 * 1024:
                self._reject(413)
                return
            post_body = self.rfile.read(content_len) if content_len > 0 else b"{}"
            try:
                req = json.loads(post_body.decode("utf-8"))
                resp = server.handle_request(req)
            except Exception as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }

            if resp is None:
                self.send_response(204)
                origin = self._cors_origin()
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.end_headers()
                return

            self._send_json(200, resp)

        def do_OPTIONS(self) -> None:
            origin = self._cors_origin()
            if self.headers.get("Origin") and origin is None:
                self._reject(403)
                return
            self.send_response(200)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers", "Content-Type, Authorization"
            )
            self.end_headers()

    httpd = ThreadingHTTPServer((host, port), McpHttpHandler)
    httpd.daemon_threads = True
    origin_state["port"] = httpd.server_address[1]
    httpd.auth_token = resolved_token
    httpd.bearer_token = resolved_token
    return httpd


def run_http_sse_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    server: VerityDiscoveryMcpServer | None = None,
    unified_only: bool = False,
    enable_workflow_fsm: bool = False,
    legacy_tools: bool = False,
    profile: str | None = None,
    auth_token: str | None = None,
) -> None:
    """Run lightweight HTTP/SSE JSON-RPC 2.0 server using Python standard library."""
    resolved_token = resolve_mcp_auth_token(auth_token)
    if auth_token is None:
        print(
            f"VERITY_HTTP_TOKEN={resolved_token}",
            file=sys.stderr,
        )
    httpd = create_http_sse_server(
        host=host,
        port=port,
        server=server,
        unified_only=unified_only,
        enable_workflow_fsm=enable_workflow_fsm,
        legacy_tools=legacy_tools,
        profile=profile,
        auth_token=resolved_token,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def run_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    transport: str = "stdio",
    server: VerityDiscoveryMcpServer | None = None,
    unified_only: bool = False,
    enable_workflow_fsm: bool = False,
    legacy_tools: bool = False,
    profile: str | None = None,
    auth_token: str | None = None,
) -> None:
    """Entrypoint to run the server in stdio or SSE/HTTP mode."""
    if transport == "stdio":
        run_stdio_server(
            server=server,
            unified_only=unified_only,
            enable_workflow_fsm=enable_workflow_fsm,
            legacy_tools=legacy_tools,
            profile=profile,
        )
    else:
        run_http_sse_server(
            host=host,
            port=port,
            server=server,
            unified_only=unified_only,
            enable_workflow_fsm=enable_workflow_fsm,
            legacy_tools=legacy_tools,
            profile=profile,
            auth_token=auth_token,
        )


def create_mcp_server() -> Callable[..., None]:
    """Return the MCP server runner entrypoint."""
    return run_server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verity MCP Security Auditor Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host address")
    parser.add_argument("--port", type=int, default=8765, help="Port number")
    parser.add_argument("--transport", default="stdio", choices=["stdio", "sse", "http"])
    args = parser.parse_args()

    run_server(host=args.host, port=args.port, transport=args.transport)
