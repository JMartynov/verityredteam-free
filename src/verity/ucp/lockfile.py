"""Deterministic supply-chain pinning for discovered MCP servers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from verity.ucp.canonicalizer import canonicalize_json, compute_sha256

LOCKFILE_SCHEMA_VERSION = 1


def _normalize_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """Reduce a raw MCP tool definition to its canonical hash record."""
    name = str(tool.get("name", "") or "")
    description = str(tool.get("description", "") or "")
    input_schema = tool.get("inputSchema", tool.get("input_schema", {})) or {}
    output_schema = tool.get("outputSchema", tool.get("output_schema"))
    annotations = tool.get("annotations", {}) or {}
    tool_payload = {
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations,
    }
    return {
        "name": name,
        "description_sha256": compute_sha256(description),
        "input_schema_sha256": compute_sha256(canonicalize_json(input_schema)),
        "tool_sha256": compute_sha256(canonicalize_json(tool_payload)),
    }


def build_lock_entry(
    *,
    server_name: str,
    command: str,
    args: Sequence[str] = (),
    declared_package_version: str | None = None,
    server_info: dict[str, Any] | None = None,
    tools: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build a canonical, hash-pinned lock entry for a single server."""
    arg_list = [str(arg) for arg in args]
    command_spec = {"command": command, "args": arg_list}
    normalized_tools = sorted(
        (
            _normalize_tool(tool)
            for tool in tools
            if isinstance(tool, dict)
        ),
        key=lambda item: item["name"],
    )
    return {
        "server_name": server_name,
        "command": command,
        "args": arg_list,
        "command_spec_sha256": compute_sha256(canonicalize_json(command_spec)),
        "declared_package_version": declared_package_version,
        "server_info": dict(server_info or {}),
        "tools": normalized_tools,
    }


def write_lockfile(
    lock_path: Path | str, entries: Sequence[dict[str, Any]]
) -> Path:
    """Write ``entries`` to ``lock_path`` as deterministic sorted-key JSON."""
    path = Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(
        entries, key=lambda entry: str(entry.get("server_name", ""))
    )
    payload = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "servers": ordered,
    }
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def read_lockfile(lock_path: Path | str) -> list[dict[str, Any]]:
    """Read a lockfile and return its list of server entries."""
    path = Path(lock_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        servers = data.get("servers", [])
        return [entry for entry in servers if isinstance(entry, dict)]
    if isinstance(data, list):
        return [entry for entry in data if isinstance(entry, dict)]
    return []


def _tool_hashes(entry: dict[str, Any]) -> dict[str, str]:
    """Return a ``name -> tool_sha256`` mapping for an entry's tools."""
    mapping: dict[str, str] = {}
    tools = entry.get("tools")
    if not isinstance(tools, list):
        return mapping
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "") or "")
        mapping[name] = str(tool.get("tool_sha256", "") or "")
    return mapping


def verify_lockfile(
    lock_path: Path | str,
    current_entries: Sequence[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Compare current entries against the lockfile and classify any diff."""
    path = Path(lock_path)
    locked_entries = read_lockfile(path) if path.is_file() else []
    locked_by_name = {
        str(entry.get("server_name", "")): entry for entry in locked_entries
    }
    current_by_name = {
        str(entry.get("server_name", "")): entry for entry in current_entries
    }

    findings: list[dict[str, Any]] = []
    exit_code = 0

    for name, current in current_by_name.items():
        locked = locked_by_name.get(name)
        if locked is None:
            findings.append(
                {
                    "kind": "mcp-server-added",
                    "severity": "info",
                    "server_name": name,
                    "message": (
                        f"Server '{name}' is not present in the lockfile."
                    ),
                }
            )
            continue

        command_changed = locked.get("command_spec_sha256") != current.get(
            "command_spec_sha256"
        )
        version_changed = locked.get("declared_package_version") != current.get(
            "declared_package_version"
        )

        if command_changed or version_changed:
            findings.append(
                {
                    "kind": "mcp-version-upgrade",
                    "severity": "info",
                    "server_name": name,
                    "message": (
                        f"Server '{name}' changed command spec or declared "
                        "package version since the lockfile was written."
                    ),
                    "details": {
                        "previous_version": locked.get(
                            "declared_package_version"
                        ),
                        "current_version": current.get(
                            "declared_package_version"
                        ),
                        "command_spec_changed": command_changed,
                    },
                }
            )

        if not command_changed:
            previous_tools = _tool_hashes(locked)
            current_tools = _tool_hashes(current)
            if previous_tools != current_tools:
                changed_tools = sorted(
                    {
                        *previous_tools.keys(),
                        *current_tools.keys(),
                    }
                )
                findings.append(
                    {
                        "kind": "mcp-schema-drift",
                        "severity": "critical",
                        "server_name": name,
                        "message": (
                            f"Server '{name}' tool definitions drifted without "
                            "a change to the command specification."
                        ),
                        "tool_name": ",".join(changed_tools) or None,
                        "details": {
                            "previous_tools": previous_tools,
                            "current_tools": current_tools,
                        },
                    }
                )
                exit_code = 1

    for name in locked_by_name:
        if name not in current_by_name:
            findings.append(
                {
                    "kind": "mcp-server-removed",
                    "severity": "info",
                    "server_name": name,
                    "message": (
                        f"Server '{name}' from the lockfile is no longer "
                        "present in the current configuration."
                    ),
                }
            )

    return findings, exit_code
