"""ATDD tests for M59 (TASK-116-FREE): Collapsed default MCP surface.

Verifies the default ``verity serve`` surface collapses to three read-only core
tools plus two MCP prompts, that legacy/DB tools are opt-in, that unlicensed
Pro actions are omitted and gated with a deterministic error envelope, and that
stdio is the default transport while HTTP/SSE is hardened.

These are Red ATDD tests: they fail until the collapsed surface is implemented.
AC-59.5 (ruff + full pytest suite) is expected green once M59 lands.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from verity import cli as verity_cli
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.server import (
    VerityDiscoveryMcpServer,
    create_http_sse_server,
)

if TYPE_CHECKING:
    from pathlib import Path

DEFAULT_TOOL_NAMES = [
    "verity_scan",
    "verity_policy_check",
    "verity_remediate_preview",
]

REQUIRED_PROMPT_NAMES = {"audit_workspace_security", "audit_mcp_configs"}


def _make_free_server(
    monkeypatch: pytest.MonkeyPatch, **kwargs: Any
) -> VerityDiscoveryMcpServer:
    """Instantiate a free-edition server with Pro plugin loading disabled."""
    monkeypatch.setattr(
        "verity.mcp_server.plugin_loader.discover_and_load_plugins",
        lambda _d: [],
        raising=False,
    )
    monkeypatch.setattr(
        "verity.mcp_server.plugin_loader.register_in_tree_pro_defaults",
        lambda _d: None,
        raising=False,
    )
    context = ServerContext(
        fingerprint_matcher=MagicMock(),
        vuln_engine=MagicMock(),
    )
    return VerityDiscoveryMcpServer(context=context, **kwargs)


def _tool_names(server: VerityDiscoveryMcpServer) -> list[str]:
    """Return the tool names advertised by a server's tools/list response."""
    response = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert response is not None and "result" in response, (
        f"tools/list returned no result: {response!r}"
    )
    tools = response["result"]["tools"]
    return [tool["name"] for tool in tools]


def _extract_payload(response: dict[str, Any]) -> dict[str, Any]:
    """Extract the JSON payload from a tools/call MCP JSON-RPC response."""
    result = response.get("result")
    assert isinstance(result, dict), (
        f"Expected tools/call result mapping, got: {response!r}"
    )
    content = result.get("content")
    assert isinstance(content, list) and content, (
        f"MCP tools/call response missing content: {response!r}"
    )
    raw = content[0].get("text")
    if isinstance(raw, dict):
        return raw
    assert isinstance(raw, str) and raw.strip(), (
        f"MCP tools/call content text missing: {response!r}"
    )
    parsed = json.loads(raw)
    assert isinstance(parsed, dict)
    return parsed


def _post_json(
    url: str, payload: dict[str, Any], headers: dict[str, str]
) -> tuple[int, bytes]:
    """POST JSON, returning (status_code, body) without raising on 4xx/5xx."""
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_default_tools_list_and_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-59.1: default surface is three read-only tools plus two prompts."""
    server = _make_free_server(monkeypatch)

    tools_resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert tools_resp is not None and "result" in tools_resp, (
        f"tools/list returned no result: {tools_resp!r}"
    )
    tools = tools_resp["result"]["tools"]
    names = [tool["name"] for tool in tools]
    assert names == DEFAULT_TOOL_NAMES, (
        f"Default tool surface must be exactly {DEFAULT_TOOL_NAMES}, got: {names}"
    )

    for tool in tools:
        annotations = tool.get("annotations", {})
        assert annotations.get("readOnlyHint") is True, (
            f"{tool['name']} must declare readOnlyHint=true"
        )
        assert annotations.get("destructiveHint") is False, (
            f"{tool['name']} must declare destructiveHint=false"
        )

    prompts_resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}
    )
    assert prompts_resp is not None and "result" in prompts_resp, (
        f"prompts/list returned no result: {prompts_resp!r}"
    )
    prompt_names = {p["name"] for p in prompts_resp["result"]["prompts"]}
    assert REQUIRED_PROMPT_NAMES.issubset(prompt_names), (
        f"Missing required prompts: {REQUIRED_PROMPT_NAMES - prompt_names}"
    )

    get_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "prompts/get",
            "params": {"name": "audit_workspace_security"},
        }
    )
    assert get_resp is not None and "result" in get_resp, (
        f"prompts/get returned no result: {get_resp!r}"
    )
    messages = get_resp["result"].get("messages")
    assert isinstance(messages, list) and messages, (
        f"prompts/get must return non-empty messages: {get_resp!r}"
    )


def test_legacy_and_db_opt_in_profiles(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AC-59.2: legacy/DB tools only appear via explicit opt-in."""
    default_server = _make_free_server(monkeypatch)
    default_names = _tool_names(default_server)
    opt_in_only = {
        "discover_mcp_endpoints",
        "verity_database_guard",
        "verity_database_oracle",
    }
    assert opt_in_only.isdisjoint(default_names), (
        f"Default surface leaked opt-in tools: {opt_in_only & set(default_names)}"
    )

    parser = verity_cli.build_parser()
    parsed = parser.parse_args(["serve", "--legacy-tools", "--profile", "db"])
    assert parsed.legacy_tools is True
    assert parsed.profile == "db"

    legacy_server = _make_free_server(monkeypatch, legacy_tools=True)
    legacy_names = _tool_names(legacy_server)
    assert "discover_mcp_endpoints" in legacy_names, (
        f"legacy_tools=True did not expose legacy tools: {legacy_names}"
    )

    db_server = _make_free_server(monkeypatch, profile="db")
    db_names = _tool_names(db_server)
    for db_tool in ("verity_database_guard", "verity_database_oracle"):
        assert db_tool in db_names, f"profile='db' missing {db_tool}: {db_names}"

    monkeypatch.chdir(tmp_path)
    (tmp_path / "verity.toml").write_text(
        "[mcp.modules]\ndatabase = true\n", encoding="utf-8"
    )
    toml_server = _make_free_server(monkeypatch)
    toml_names = _tool_names(toml_server)
    for db_tool in ("verity_database_guard", "verity_database_oracle"):
        assert db_tool in toml_names, (
            f"[mcp.modules] database=true missing {db_tool}: {toml_names}"
        )


def test_unlicensed_pro_actions_omitted_and_gated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AC-59.3: unlicensed Pro actions omitted; direct calls gated."""
    server = _make_free_server(monkeypatch)

    names = _tool_names(server)
    assert "verity_remediate_apply" not in names, (
        f"verity_remediate_apply must be omitted without a license: {names}"
    )

    call_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "verity_remediate_apply",
                "arguments": {
                    "repo_root": str(tmp_path),
                    "patch": "",
                    "patch_sha256": "0" * 64,
                    "user_confirmed": True,
                },
            },
        }
    )
    assert call_resp is not None
    payload = _extract_payload(call_resp)
    assert payload.get("error_code") == "UNAVAILABLE_IN_COMMUNITY_EDITION", (
        f"Expected UNAVAILABLE_IN_COMMUNITY_EDITION envelope: {payload!r}"
    )
    assert payload.get("retryable") is False, (
        f"Gated envelope must set retryable=False: {payload!r}"
    )
    free_alt = payload.get("free_alternative")
    assert isinstance(free_alt, str) and free_alt.strip(), (
        f"Gated envelope must include non-empty free_alternative: {payload!r}"
    )

    # Benign control: preview returns diff + sha256 without mutating disk.
    target = tmp_path / "mcp.json"
    original = '{"mcpServers": {}}\n'
    target.write_text(original, encoding="utf-8")

    preview_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "verity_remediate_preview",
                "arguments": {"repo_root": str(tmp_path), "path": str(target)},
            },
        }
    )
    assert preview_resp is not None
    preview = _extract_payload(preview_resp)
    patch_sha = preview.get("patch_sha256")
    assert isinstance(patch_sha, str) and len(patch_sha) == 64, (
        f"preview must return a 64-char patch_sha256: {preview!r}"
    )
    assert all(ch in "0123456789abcdefABCDEF" for ch in patch_sha), (
        f"patch_sha256 must be hexadecimal: {patch_sha!r}"
    )

    diff_text = preview.get("diff")
    if diff_text is None:
        diff_text = preview.get("patch")
    assert isinstance(diff_text, str) and (
        "---" in diff_text or "+++" in diff_text
    ), f"preview must return a unified diff: {preview!r}"

    assert target.read_text(encoding="utf-8") == original, (
        "verity_remediate_preview must not mutate files on disk"
    )


def test_stdio_default_and_http_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-59.4: stdio default; HTTP validates Origin and requires bearer token."""
    parser = verity_cli.build_parser()
    default_args = parser.parse_args(["serve"])
    assert default_args.transport == "stdio", (
        f"verity serve must default to stdio, got: {default_args.transport!r}"
    )
    assert default_args.host == "127.0.0.1", (
        f"verity serve must bind 127.0.0.1 by default, got: {default_args.host!r}"
    )

    server = _make_free_server(monkeypatch)
    httpd = create_http_sse_server(host="127.0.0.1", port=0, server=server)
    port = httpd.server_address[1]
    token = (
        getattr(httpd, "auth_token", None)
        or getattr(httpd, "bearer_token", None)
        or getattr(server, "auth_token", None)
    )
    if not token:
        httpd.server_close()
        pytest.fail(
            "HTTP MCP server must expose a per-session bearer token "
            "(auth_token/bearer_token); none found."
        )

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/message"
    rpc_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    valid_origin = f"http://127.0.0.1:{port}"

    try:
        status, _ = _post_json(
            url,
            rpc_body,
            {
                "Content-Type": "application/json",
                "Origin": "http://evil.example.com",
                "Authorization": f"Bearer {token}",
            },
        )
        assert status == 403, f"Invalid Origin must yield 403, got {status}"

        status, _ = _post_json(
            url,
            rpc_body,
            {"Content-Type": "application/json", "Origin": valid_origin},
        )
        assert status == 401, f"Missing bearer token must yield 401, got {status}"

        status, body = _post_json(
            url,
            rpc_body,
            {
                "Content-Type": "application/json",
                "Origin": valid_origin,
                "Authorization": f"Bearer {token}",
            },
        )
        assert status == 200, f"Authenticated request must yield 200, got {status}"
        data = json.loads(body)
        assert "result" in data and "tools" in data["result"], (
            f"Authenticated tools/list must return result.tools: {data!r}"
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
