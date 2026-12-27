"""Onboarding patchers for VS Code Copilot MCP configuration."""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.onboarding.backup import AtomicBackupManager
from verity.onboarding.config_scanner import StaticConfigScanner
from verity.onboarding.jsonc_patcher import (
    _append_member,
    _atomic_write,
    _make_value_serializer,
    _parse_object,
    _skip_ws_comments,
)
from verity.onboarding.models import ConfigAssessmentReport

__all__ = [
    "VsCodeCopilotPatchResult",
    "VsCodeCopilotPatcher",
    "VsCodePatchFileResult",
]

_DEFAULT_SERVER_CONFIG: dict[str, Any] = {
    "command": "verity",
    "args": ["serve"],
}
_MISSING = object()


@dataclass(frozen=True)
class VsCodePatchFileResult:
    """Outcome of patching a single VS Code configuration file."""

    path: Path
    changed: bool
    backup_path: Path | None


@dataclass(frozen=True)
class VsCodeCopilotPatchResult:
    """Outcome of patching a VS Code workspace for Copilot MCP."""

    mcp_config: VsCodePatchFileResult
    settings_config: VsCodePatchFileResult | None
    report: ConfigAssessmentReport


class VsCodeCopilotPatcher:
    """Patch VS Code MCP and settings JSONC files with backups."""

    def __init__(
        self, *, backup_manager: AtomicBackupManager | None = None
    ) -> None:
        self._backup_manager = backup_manager or AtomicBackupManager()

    def patch_mcp_json(
        self,
        mcp_config_path: str | Path,
        server_name: str,
        server_config: dict[str, Any],
        *,
        create_backup: bool = True,
    ) -> VsCodePatchFileResult:
        """Patch ``.vscode/mcp.json`` under the top-level ``servers`` key."""
        path = Path(mcp_config_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        existed = path.is_file()
        if not existed:
            content = (
                json.dumps(
                    {"servers": {server_name: server_config}},
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            )
            backup_path = self._write(
                path,
                content,
                existed=False,
                create_backup=create_backup,
            )
            return VsCodePatchFileResult(
                path=path, changed=True, backup_path=backup_path
            )

        original = path.read_text(encoding="utf-8")
        updated = _patch_servers_text(original, server_name, server_config)
        if updated is None or updated == original:
            return VsCodePatchFileResult(
                path=path, changed=False, backup_path=None
            )
        backup_path = self._write(
            path,
            updated,
            existed=True,
            create_backup=create_backup,
        )
        return VsCodePatchFileResult(
            path=path, changed=True, backup_path=backup_path
        )

    def patch_settings_json(
        self,
        settings_path: str | Path,
        settings_updates: dict[str, Any],
        *,
        create_backup: bool = True,
    ) -> VsCodePatchFileResult:
        """Merge top-level settings keys into ``.vscode/settings.json``."""
        path = Path(settings_path)
        updates = dict(settings_updates)
        if not updates and not path.is_file():
            return VsCodePatchFileResult(
                path=path, changed=False, backup_path=None
            )
        path.parent.mkdir(parents=True, exist_ok=True)
        existed = path.is_file()
        if not existed:
            content = json.dumps(updates, indent=2, ensure_ascii=False) + "\n"
            backup_path = self._write(
                path,
                content,
                existed=False,
                create_backup=create_backup,
            )
            return VsCodePatchFileResult(
                path=path, changed=True, backup_path=backup_path
            )

        original = path.read_text(encoding="utf-8")
        updated = _patch_root_members_text(original, updates)
        if updated is None or updated == original:
            return VsCodePatchFileResult(
                path=path, changed=False, backup_path=None
            )
        backup_path = self._write(
            path,
            updated,
            existed=True,
            create_backup=create_backup,
        )
        return VsCodePatchFileResult(
            path=path, changed=True, backup_path=backup_path
        )

    def patch_workspace(
        self,
        workspace_dir: str | Path,
        server_name: str = "verity",
        server_config: dict[str, Any] | None = None,
        *,
        auto_approve_settings: dict[str, Any] | None = None,
        create_backup: bool = True,
    ) -> VsCodeCopilotPatchResult:
        """Patch a VS Code workspace's MCP and optional settings files."""
        workspace = Path(workspace_dir)
        vscode_dir = workspace / ".vscode"
        mcp_path = vscode_dir / "mcp.json"
        settings_path = vscode_dir / "settings.json"
        config = (
            dict(server_config)
            if server_config is not None
            else _default_server_config()
        )
        mcp_result = self.patch_mcp_json(
            mcp_path,
            server_name,
            config,
            create_backup=create_backup,
        )
        settings_result: VsCodePatchFileResult | None = None
        if auto_approve_settings is not None:
            settings_result = self.patch_settings_json(
                settings_path,
                auto_approve_settings,
                create_backup=create_backup,
            )
        report = _build_report(mcp_path)
        return VsCodeCopilotPatchResult(
            mcp_config=mcp_result,
            settings_config=settings_result,
            report=report,
        )

    def restore(
        self, backup_path: str | Path, target_path: str | Path
    ) -> None:
        """Restore ``target_path`` from a previously created backup."""
        self._backup_manager.restore_backup(backup_path, target_path)

    def _write(
        self,
        path: Path,
        content: str,
        *,
        existed: bool,
        create_backup: bool,
    ) -> Path | None:
        backup_path: Path | None = None
        if existed and create_backup:
            backup_path = self._backup_manager.create_backup(path)
        try:
            _atomic_write(path, content)
        except BaseException:
            if backup_path is not None:
                with contextlib.suppress(OSError):
                    self._backup_manager.restore_backup(backup_path, path)
                with contextlib.suppress(OSError):
                    os.unlink(backup_path)
            raise
        return backup_path


def _patch_servers_text(
    text: str,
    server_name: str,
    server_config: dict[str, Any],
) -> str | None:
    root_start = _skip_ws_comments(text, 0)
    if root_start >= len(text) or text[root_start] != "{":
        raise ValueError("Root of JSONC configuration must be an object")

    root_members, root_close = _parse_object(text, root_start)
    serializer = _make_value_serializer(server_config, server_name)
    servers_member = next(
        (member for member in root_members if member["key"] == "servers"),
        None,
    )
    if servers_member is None:
        def serialize_servers(member_indent: str) -> str:
            inner_indent = member_indent + "  "
            server_value = serializer(inner_indent)
            server_key = json.dumps(server_name, ensure_ascii=False)
            return (
                "{\n"
                + inner_indent
                + server_key
                + ": "
                + server_value
                + "\n"
                + member_indent
                + "}"
            )

        return _append_member(
            text, root_start, root_close, "servers", serialize_servers
        )

    servers_start = servers_member["value_start"]
    if servers_start >= len(text) or text[servers_start] != "{":
        raise ValueError("`servers` must be an object")
    return _patch_object_entry(
        text, servers_start, server_name, server_config, serializer
    )


def _patch_object_entry(
    text: str,
    obj_start: int,
    key: str,
    value: Any,
    serializer: Callable[[str], str],
) -> str | None:
    members, obj_close = _parse_object(text, obj_start)
    existing = next(
        (member for member in members if member["key"] == key), None
    )
    if existing is None:
        return _append_member(text, obj_start, obj_close, key, serializer)
    existing_value = _loads_jsonc(
        text, existing["value_start"], existing["value_end"]
    )
    if existing_value == value:
        return None
    indent = _line_indent(text, existing["key_start"])
    serialized = serializer(indent)
    return (
        text[: existing["value_start"]]
        + serialized
        + text[existing["value_end"] :]
    )


def _patch_root_members_text(
    text: str, updates: dict[str, Any]
) -> str | None:
    current = text
    changed = False
    for key, value in updates.items():
        root_start = _skip_ws_comments(current, 0)
        if root_start >= len(current) or current[root_start] != "{":
            raise ValueError("Root of JSONC configuration must be an object")
        members, obj_close = _parse_object(current, root_start)
        existing = next(
            (member for member in members if member["key"] == key), None
        )
        serializer = _make_value_serializer(value, "")
        if existing is None:
            current = _append_member(
                current, root_start, obj_close, key, serializer
            )
            changed = True
            continue
        existing_value = _loads_jsonc(
            current, existing["value_start"], existing["value_end"]
        )
        if existing_value == value:
            continue
        indent = _line_indent(current, existing["key_start"])
        serialized = serializer(indent)
        current = (
            current[: existing["value_start"]]
            + serialized
            + current[existing["value_end"] :]
        )
        changed = True
    return current if changed else None


def _build_report(mcp_path: Path) -> ConfigAssessmentReport:
    try:
        data = MultiClientConfigScanner._parse_file_data(mcp_path)
    except Exception:
        return StaticConfigScanner.scan_file(mcp_path)
    if isinstance(data, dict):
        normalized = {"mcpServers": data.get("servers", {})}
        return StaticConfigScanner.scan_dict(normalized, str(mcp_path))
    return StaticConfigScanner.scan_file(mcp_path)


def _loads_jsonc(text: str, start: int, end: int) -> object:
    try:
        return json.loads(_strip_comments(text[start:end]))
    except json.JSONDecodeError:
        return _MISSING


def _strip_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(text[start:i])
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (
                text[i] == "*" and text[i + 1] == "/"
            ):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _line_indent(text: str, index: int) -> str:
    line_start = text.rfind("\n", 0, index) + 1
    prefix = text[line_start:index]
    return prefix[: len(prefix) - len(prefix.lstrip(" \t"))]


def _default_server_config() -> dict[str, Any]:
    from verity.onboarding.controller import resolve_durable_mcp_command

    resolved = resolve_durable_mcp_command()
    return {
        "command": resolved["command"],
        "args": list(resolved["args"]),
    }
