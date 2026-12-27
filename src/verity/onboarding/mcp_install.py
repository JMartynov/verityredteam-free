"""Unified JSONC-safe MCP server install and rollback."""

from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path
from typing import Any

from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    TransportType,
)
from verity.onboarding.backup import AtomicBackupManager
from verity.onboarding.controller import resolve_durable_mcp_command
from verity.onboarding.jsonc_patcher import (
    _atomic_write,
    patch_top_level_server_text,
)

__all__ = ["install_mcp", "rollback_mcp"]


_PROJECT_CLIENT_TARGETS: dict[str, tuple[str, str]] = {
    "cursor": (".cursor/mcp.json", "mcpServers"),
    "vscode": (".vscode/mcp.json", "servers"),
    "claude-code": (".mcp.json", "mcpServers"),
    "claude": (".mcp.json", "mcpServers"),
    "claude-desktop": (".mcp.json", "mcpServers"),
    "windsurf": (".mcp.json", "mcpServers"),
    "cline": (".mcp.json", "mcpServers"),
    "roo-code": (".mcp.json", "mcpServers"),
}
_DEFAULT_PROJECT_TARGET = (".mcp.json", "mcpServers")


def _resolve_project_target(
    workspace: Path, client: str | None
) -> tuple[Path, str]:
    key = (client or "").strip().lower()
    rel, top_key = _PROJECT_CLIENT_TARGETS.get(key, _DEFAULT_PROJECT_TARGET)
    return workspace / rel, top_key


def _resolve_user_target(client: str | None) -> tuple[Path, str]:
    from verity.onboarding.claude_desktop import (
        default_claude_desktop_config_path,
    )

    key = (client or "").strip().lower()
    home = Path.home()
    if key == "cursor":
        return home / ".cursor" / "mcp.json", "mcpServers"
    if key == "vscode":
        return home / ".vscode" / "mcp.json", "servers"
    if key == "claude-code":
        return home / ".mcp.json", "mcpServers"
    return default_claude_desktop_config_path(), "mcpServers"


def _run_preflight(cmd: dict[str, Any]) -> Any:
    from verity.discovery.models import LiveServerCapability
    from verity.discovery.transports.stdio import StdioDiscoveryTransport

    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="verity",
        command=cmd["command"],
        args=tuple(cmd["args"]),
        transport_type=TransportType.STDIO,
    )
    try:
        return StdioDiscoveryTransport().inspect(config)
    except Exception as exc:
        return LiveServerCapability(
            server_name="verity",
            is_responsive=False,
            error_message=str(exc),
        )


def install_mcp(
    workspace: Path,
    *,
    client: str | None = None,
    scope: str = "project",
    transport: str = "stdio",
) -> int:
    """Install the Verity MCP server entry for the requested client/scope."""
    workspace = Path(workspace)
    if scope == "user":
        target_path, top_key = _resolve_user_target(client)
    else:
        target_path, top_key = _resolve_project_target(workspace, client)

    cmd = resolve_durable_mcp_command()
    server_config: dict[str, Any] = {
        "command": cmd["command"],
        "args": list(cmd["args"]),
    }

    existed = target_path.is_file()
    original_bytes = target_path.read_bytes() if existed else None
    original_text = (
        original_bytes.decode("utf-8") if original_bytes is not None else None
    )

    if original_text is None:
        patched_text = (
            json.dumps(
                {top_key: {"verity": server_config}},
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    else:
        patched_text = patch_top_level_server_text(
            original_text, top_key, "verity", server_config
        )

    if patched_text is None or patched_text == original_text:
        return 0

    target_path.parent.mkdir(parents=True, exist_ok=True)
    manager = AtomicBackupManager()
    manager.create_manifest_backup(
        workspace, [(target_path, existed, original_bytes)]
    )
    _atomic_write(target_path, patched_text)

    if transport == "stdio":
        capability = _run_preflight(cmd)
        if not getattr(capability, "is_responsive", True):
            with contextlib.suppress(Exception):
                manager.rollback_latest(workspace)
            return 1
    return 0


def rollback_mcp(workspace: Path) -> int:
    """Restore the most recent manifest-backed MCP install backup."""
    manager = AtomicBackupManager()
    try:
        manager.rollback_latest(workspace)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0
