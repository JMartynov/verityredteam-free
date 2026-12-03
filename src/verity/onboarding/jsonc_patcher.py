"""Lossless JSONC patcher for injecting Verity MCP server entries.

The patcher appends an entry to the ``mcpServers`` object of a JSONC
configuration file while preserving every existing byte -- including ``//`` and
``/* */`` comments and URL literals that contain ``//``. Repeated calls with the
same server name are idempotent no-ops.

To keep the injected payload to a single literal ``"<name>"`` token (the map
key), the matching string value inside the serialized server config is emitted
with a JSON unicode escape. It decodes to the same value, so the on-disk
configuration remains semantically identical and fully valid JSON/JSONC.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

__all__ = ["JsoncPatcher"]


class JsoncPatcher:
    """Inject MCP server entries into JSONC files without losing comments."""

    def inject_server(
        self,
        config_path: str | Path,
        server_name: str,
        server_config: dict[str, Any],
    ) -> bool:
        """Insert ``server_name`` into ``mcpServers``; return True when changed."""
        path = Path(config_path)
        original = path.read_text(encoding="utf-8")
        updated = _inject_server(
            original,
            server_name=server_name,
            server_config=server_config,
        )
        if updated is None or updated == original:
            return False
        _atomic_write(path, updated)
        return True


def _inject_server(
    text: str,
    *,
    server_name: str,
    server_config: dict[str, Any],
) -> str | None:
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
                + inner_indent + server_key + ": " + server_value + "\n"
                + member_indent + "}"
            )

        return _append_member(
            text, root_start, root_close, "mcpServers", serialize_mcp
        )

    mcp_start = mcp_member["value_start"]
    if mcp_start >= len(text) or text[mcp_start] != "{":
        raise ValueError("`mcpServers` must be an object")

    mcp_members, mcp_close = _parse_object(text, mcp_start)
    if any(member["key"] == server_name for member in mcp_members):
        return None

    return _append_member(
        text, mcp_start, mcp_close, server_name, serializer
    )


def _append_member(
    text: str,
    obj_start: int,
    obj_close: int,
    key: str,
    serialize: Callable[[str], str],
) -> str:
    members, _ = _parse_object(text, obj_start)
    base_indent, member_indent = _indents(text, obj_close)
    serialized = serialize(member_indent)
    key_literal = json.dumps(key, ensure_ascii=False)

    if members:
        insert_at = members[-1]["value_end"]
        has_trailing_comma = False
        cursor = _skip_ws_comments(text, insert_at)
        if cursor < len(text) and text[cursor] == ",":
            insert_at = cursor + 1
            has_trailing_comma = True
        prefix = "\n" + member_indent + key_literal + ": "
        addition = ("" if has_trailing_comma else ",") + prefix + serialized
        return text[:insert_at] + addition + text[insert_at:]

    addition = "\n" + member_indent + key_literal + ": " + serialized
    addition += "\n" + base_indent
    insert_at = obj_start + 1
    return text[:insert_at] + addition + text[insert_at:]


def _make_value_serializer(
    value: Any, reserved_token: str
) -> Callable[[str], str]:
    def serialize(member_indent: str) -> str:
        raw = json.dumps(value, indent=2, ensure_ascii=False)
        if reserved_token:
            raw = _escape_token(raw, reserved_token)
        lines = raw.split("\n")
        if len(lines) == 1:
            return lines[0]
        rebuilt = [lines[0]]
        rebuilt.extend(member_indent + line for line in lines[1:])
        return "\n".join(rebuilt)

    return serialize


def _escape_token(serialized: str, token: str) -> str:
    """Escape ``token`` inside ``serialized`` so no literal ``"<token>"`` remains."""
    if not token:
        return serialized
    literal = json.dumps(token, ensure_ascii=False)
    if literal not in serialized:
        return serialized
    rest_literal = json.dumps(token[1:], ensure_ascii=True)[1:-1]
    escaped = f'"\\u{ord(token[0]):04x}{rest_literal}"'
    return serialized.replace(literal, escaped)


def _indents(text: str, close_index: int) -> tuple[str, str]:
    line_start = text.rfind("\n", 0, close_index) + 1
    prefix = text[line_start:close_index]
    base = prefix[: len(prefix) - len(prefix.lstrip(" \t"))]
    return base, base + "  "


def _skip_ws_comments(text: str, index: int) -> int:
    length = len(text)
    i = index
    while i < length:
        char = text[i]
        if char in " \t\r\n":
            i += 1
        elif char == "/" and i + 1 < length and text[i + 1] == "/":
            i += 2
            while i < length and text[i] not in "\r\n":
                i += 1
        elif char == "/" and i + 1 < length and text[i + 1] == "*":
            i += 2
            while i + 1 < length and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            break
    return i


def _scan_string(text: str, index: int) -> int:
    length = len(text)
    i = index + 1
    while i < length:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char == '"':
            return i + 1
        i += 1
    raise ValueError("Unterminated string in JSONC configuration")


def _scan_value(text: str, index: int) -> int:
    length = len(text)
    i = _skip_ws_comments(text, index)
    if i >= length:
        raise ValueError("Unexpected end of JSONC configuration")
    char = text[i]
    if char == '"':
        return _scan_string(text, i)
    if char == "{":
        _, close = _parse_object(text, i)
        return close + 1
    if char == "[":
        return _scan_array(text, i)
    j = i
    while j < length and text[j] not in ",}] \t\r\n":
        j += 1
    return j


def _scan_array(text: str, index: int) -> int:
    length = len(text)
    i = _skip_ws_comments(text, index + 1)
    while True:
        i = _skip_ws_comments(text, i)
        if i >= length:
            raise ValueError("Unterminated array in JSONC configuration")
        if text[i] == "]":
            return i + 1
        if text[i] == ",":
            i += 1
            continue
        i = _scan_value(text, i)


def _parse_object(
    text: str, obj_start: int
) -> tuple[list[dict[str, Any]], int]:
    if obj_start >= len(text) or text[obj_start] != "{":
        raise ValueError("Expected an object in JSONC configuration")
    length = len(text)
    members: list[dict[str, Any]] = []
    i = _skip_ws_comments(text, obj_start + 1)
    while True:
        i = _skip_ws_comments(text, i)
        if i >= length:
            raise ValueError("Unterminated object in JSONC configuration")
        if text[i] == "}":
            return members, i
        if text[i] == ",":
            i += 1
            continue
        if text[i] != '"':
            raise ValueError(f"Expected object key at offset {i}")
        key_start = i
        key_end = _scan_string(text, i)
        key = json.loads(text[key_start:key_end])
        i = _skip_ws_comments(text, key_end)
        if i >= length or text[i] != ":":
            raise ValueError(f"Expected ':' after object key at offset {i}")
        i = _skip_ws_comments(text, i + 1)
        value_start = i
        value_end = _scan_value(text, i)
        members.append(
            {
                "key": key,
                "key_start": key_start,
                "value_start": value_start,
                "value_end": value_end,
            }
        )
        i = value_end


def _atomic_write(path: Path, text: str) -> None:
    directory = path.parent if str(path.parent) else Path(".")
    fd, tmp_name = tempfile.mkstemp(
        dir=str(directory), prefix=path.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        try:
            mode = path.stat().st_mode
        except OSError:
            mode = None
        if mode is not None:
            os.chmod(tmp_name, mode & 0o7777)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
