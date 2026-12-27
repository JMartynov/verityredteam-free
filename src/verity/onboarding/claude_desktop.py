"""Onboarding patcher for Claude Desktop MCP configuration."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verity.onboarding.backup import AtomicBackupManager
from verity.onboarding.config_scanner import StaticConfigScanner
from verity.onboarding.jsonc_patcher import (
    JsoncPatcher,
    _append_member,
    _atomic_write,
    _make_value_serializer,
    _parse_object,
    _skip_ws_comments,
)
from verity.onboarding.models import ConfigAssessmentReport

__all__ = [
    "ClaudeDesktopPatchResult",
    "ClaudeDesktopPatcher",
    "default_claude_desktop_config_path",
]

_DEFAULT_SERVER_CONFIG: dict[str, Any] = {
    "command": "verity",
    "args": ["serve"],
}
_MISSING = object()


@dataclass(frozen=True)
class ClaudeDesktopPatchResult:
    """Outcome of patching a Claude Desktop configuration file."""

    config_path: Path
    changed: bool
    backup_path: Path | None
    report: ConfigAssessmentReport


def default_claude_desktop_config_path() -> Path:
    """Return the platform-default Claude Desktop MCP config path."""
    home = Path.home()
    if sys.platform == "darwin":
        return (
            home
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else home / "AppData" / "Roaming"
        return base / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


class ClaudeDesktopPatcher:
    """Patch Claude Desktop MCP config with backups and assessment."""

    def __init__(
        self,
        *,
        jsonc_patcher: JsoncPatcher | None = None,
        backup_manager: AtomicBackupManager | None = None,
    ) -> None:
        self._jsonc_patcher = jsonc_patcher or JsoncPatcher()
        self._backup_manager = backup_manager or AtomicBackupManager()

    def patch(
        self,
        config_path: str | Path | None = None,
        server_name: str = "verity",
        server_config: dict[str, Any] | None = None,
        *,
        create_backup: bool = True,
    ) -> ClaudeDesktopPatchResult:
        """Inject or update a server entry in Claude Desktop config."""
        path = (
            Path(config_path)
            if config_path is not None
            else default_claude_desktop_config_path()
        )
        config = (
            dict(server_config)
            if server_config is not None
            else _default_server_config()
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        existed = path.is_file()
        original_text = (
            path.read_text(encoding="utf-8") if existed else "{}"
        )
        updated, inserted = _patch_mcp_servers_text(
            original_text, server_name, config
        )
        changed = updated is not None and updated != original_text
        backup_path: Path | None = None

        if changed and updated is not None:
            if existed and create_backup:
                backup_path = self._backup_manager.create_backup(path)
            try:
                if existed and inserted:
                    wrote = self._jsonc_patcher.inject_server(
                        path, server_name, config
                    )
                    if not wrote:
                        _atomic_write(path, updated)
                else:
                    _atomic_write(path, updated)
            except BaseException:
                if backup_path is not None:
                    with contextlib.suppress(OSError):
                        self._backup_manager.restore_backup(
                            backup_path, path
                        )
                    with contextlib.suppress(OSError):
                        os.unlink(backup_path)
                raise

        report = StaticConfigScanner.scan_file(path)
        return ClaudeDesktopPatchResult(
            config_path=path,
            changed=changed,
            backup_path=backup_path,
            report=report,
        )

    def restore(
        self, backup_path: str | Path, target_path: str | Path
    ) -> None:
        """Restore ``target_path`` from a previously created backup."""
        self._backup_manager.restore_backup(backup_path, target_path)


def _patch_mcp_servers_text(
    text: str,
    server_name: str,
    server_config: dict[str, Any],
) -> tuple[str | None, bool]:
    root_start = _skip_ws_comments(text, 0)
    if root_start >= len(text) or text[root_start] != "{":
        raise ValueError("Root of JSONC configuration must be an object")

    root_members, root_close = _parse_object(text, root_start)
    serializer = _make_value_serializer(server_config, server_name)
    mcp_member = next(
        (member for member in root_members if member["key"] == "mcpServers"),
        None,
    )

    if mcp_member is None:
        def serialize_mcp(member_indent: str) -> str:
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

        return (
            _append_member(
                text, root_start, root_close, "mcpServers", serialize_mcp
            ),
            True,
        )

    mcp_start = mcp_member["value_start"]
    if mcp_start >= len(text) or text[mcp_start] != "{":
        raise ValueError("`mcpServers` must be an object")

    return _patch_object_entry(
        text, mcp_start, server_name, server_config, serializer
    )


def _patch_object_entry(
    text: str,
    obj_start: int,
    key: str,
    value: Any,
    serializer: Callable[[str], str],
) -> tuple[str | None, bool]:
    members, obj_close = _parse_object(text, obj_start)
    existing = next(
        (member for member in members if member["key"] == key), None
    )
    if existing is None:
        return (
            _append_member(text, obj_start, obj_close, key, serializer),
            True,
        )
    existing_value = _loads_jsonc(
        text, existing["value_start"], existing["value_end"]
    )
    if existing_value == value:
        return None, False
    indent = _line_indent(text, existing["key_start"])
    serialized = serializer(indent)
    replaced = (
        text[: existing["value_start"]]
        + serialized
        + text[existing["value_end"] :]
    )
    return replaced, False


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
