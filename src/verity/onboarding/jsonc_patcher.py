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
import re
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

__all__ = [
    "JsoncPatcher",
    "JsoncToken",
    "patch_server_config_file",
    "patch_top_level_server_text",
    "remove_server_entry_file",
    "set_top_level_jsonc_key",
    "tokenize_jsonc",
]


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


_MISSING = object()

_JSONC_STRING_OR_COMMENT_RE = re.compile(
    r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.DOTALL
)
_JSONC_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


class JsoncToken(NamedTuple):
    """A single lexical token from a JSONC document."""

    kind: str
    value: str
    start: int
    end: int


def tokenize_jsonc(text: str) -> list[JsoncToken]:
    """Lex a JSONC document into tokens, preserving strings and comments."""
    tokens: list[JsoncToken] = []
    i = 0
    length = len(text)
    while i < length:
        char = text[i]
        if char in " \t\r\n":
            start = i
            while i < length and text[i] in " \t\r\n":
                i += 1
            tokens.append(JsoncToken("whitespace", text[start:i], start, i))
        elif char == '"':
            start = i
            i += 1
            while i < length:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            tokens.append(JsoncToken("string", text[start:i], start, i))
        elif char == "/" and i + 1 < length and text[i + 1] == "/":
            start = i
            i += 2
            while i < length and text[i] not in "\r\n":
                i += 1
            tokens.append(JsoncToken("line_comment", text[start:i], start, i))
        elif char == "/" and i + 1 < length and text[i + 1] == "*":
            start = i
            i += 2
            while i + 1 < length and not (
                text[i] == "*" and text[i + 1] == "/"
            ):
                i += 1
            i = min(i + 2, length)
            tokens.append(
                JsoncToken("block_comment", text[start:i], start, i)
            )
        elif char in "{}[]:,":
            tokens.append(JsoncToken("punctuation", char, i, i + 1))
            i += 1
        else:
            start = i
            while (
                i < length
                and text[i] not in ' \t\r\n{}[]:,"'
                and not (
                    text[i] == "/"
                    and i + 1 < length
                    and text[i + 1] in ("/", "*")
                )
            ):
                i += 1
            if i == start:
                i += 1
            tokens.append(JsoncToken("literal", text[start:i], start, i))
    return tokens


def _strip_jsonc_comments(text: str) -> str:
    return _JSONC_STRING_OR_COMMENT_RE.sub(
        lambda match: match.group(1) if match.group(1) else "", text
    )


def _normalize_jsonc(text: str) -> str:
    stripped = _strip_jsonc_comments(text)
    tokens = tokenize_jsonc(stripped)
    out: list[str] = []
    for idx, tok in enumerate(tokens):
        if tok.kind == "punctuation" and tok.value == ",":
            j = idx + 1
            while j < len(tokens) and tokens[j].kind == "whitespace":
                j += 1
            if (
                j < len(tokens)
                and tokens[j].kind == "punctuation"
                and tokens[j].value in ("}", "]")
            ):
                continue
        out.append(tok.value)
    return "".join(out)


def _validate_jsonc(text: str) -> None:
    json.loads(_normalize_jsonc(text))


def _line_indent(text: str, index: int) -> str:
    line_start = text.rfind("\n", 0, index) + 1
    prefix = text[line_start:index]
    return prefix[: len(prefix) - len(prefix.lstrip(" \t"))]


def _loads_jsonc_slice(text: str, start: int, end: int) -> object:
    try:
        return json.loads(_normalize_jsonc(text[start:end]))
    except json.JSONDecodeError:
        return _MISSING


def set_top_level_jsonc_key(text: str, key: str, value: Any) -> str:
    """Set or replace a top-level object key, preserving JSONC formatting."""
    root_start = _skip_ws_comments(text, 0)
    if root_start >= len(text) or text[root_start] != "{":
        raise ValueError("Root of JSONC configuration must be an object")
    members, obj_close = _parse_object(text, root_start)
    existing = next(
        (member for member in members if member["key"] == key), None
    )
    serializer = _make_value_serializer(value, "")
    if existing is not None:
        indent = _line_indent(text, existing["key_start"])
        serialized = serializer(indent)
        updated = (
            text[: existing["value_start"]]
            + serialized
            + text[existing["value_end"] :]
        )
    else:
        updated = _append_member(text, root_start, obj_close, key, serializer)
    _validate_jsonc(updated)
    return updated


def _patch_object_entry_text(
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
    existing_value = _loads_jsonc_slice(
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


def patch_top_level_server_text(
    text: str,
    top_key: str,
    server_name: str,
    server_config: dict[str, Any],
) -> str | None:
    """Insert or update a server entry; return None when unchanged."""
    root_start = _skip_ws_comments(text, 0)
    if root_start >= len(text) or text[root_start] != "{":
        raise ValueError("Root of JSONC configuration must be an object")
    root_members, root_close = _parse_object(text, root_start)
    serializer = _make_value_serializer(server_config, server_name)
    top_member = next(
        (member for member in root_members if member["key"] == top_key),
        None,
    )
    if top_member is None:

        def _serialize_top(member_indent: str) -> str:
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

        updated = _append_member(
            text, root_start, root_close, top_key, _serialize_top
        )
    else:
        top_start = top_member["value_start"]
        if top_start >= len(text) or text[top_start] != "{":
            raise ValueError(f"`{top_key}` must be an object")
        updated = _patch_object_entry_text(
            text, top_start, server_name, server_config, serializer
        )
        if updated is None:
            return None
    _validate_jsonc(updated)
    return updated


def patch_server_config_file(
    config_path: str | Path,
    top_key: str,
    server_name: str,
    server_config: dict[str, Any],
) -> bool:
    """Patch a server entry in ``config_path``; return True when written."""
    path = Path(config_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        payload = {top_key: {server_name: server_config}}
        content = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        _atomic_write(path, content)
        return True
    original = path.read_text(encoding="utf-8")
    updated = patch_top_level_server_text(
        original, top_key, server_name, server_config
    )
    if updated is None or updated == original:
        return False
    _atomic_write(path, updated)
    return True


def remove_server_entry_text(
    text: str,
    top_key: str,
    server_name: str,
) -> str | None:
    """Remove a server entry, preserving surrounding JSONC formatting."""
    root_start = _skip_ws_comments(text, 0)
    if root_start >= len(text) or text[root_start] != "{":
        raise ValueError("Root of JSONC configuration must be an object")
    root_members, _root_close = _parse_object(text, root_start)
    top_member = next(
        (member for member in root_members if member["key"] == top_key),
        None,
    )
    if top_member is None:
        return None
    top_start = top_member["value_start"]
    if top_start >= len(text) or text[top_start] != "{":
        return None
    members, _obj_close = _parse_object(text, top_start)
    target = next(
        (member for member in members if member["key"] == server_name),
        None,
    )
    if target is None:
        return None
    start = target["key_start"]
    line_start = text.rfind("\n", 0, start) + 1
    if text[line_start:start].strip() == "":
        start = line_start
    end = target["value_end"]
    after = _skip_ws_comments(text, end)
    if after < len(text) and text[after] == ",":
        end = after + 1
    else:
        before = start - 1
        while before > 0 and text[before] in " \t\r\n":
            before -= 1
        if before >= 0 and text[before] == ",":
            start = before
    updated = text[:start] + text[end:]
    _validate_jsonc(updated)
    return updated


def remove_server_entry_file(
    config_path: str | Path,
    top_key: str,
    server_name: str,
) -> bool:
    """Remove a server entry from ``config_path``; return True when written."""
    path = Path(config_path)
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8")
    updated = remove_server_entry_text(original, top_key, server_name)
    if updated is None or updated == original:
        return False
    _atomic_write(path, updated)
    return True
