"""Persistent MCP bearer-token resolution shared by server, CLI, and doctor."""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

DEFAULT_TOKEN_FILENAME = "mcp_token"


def token_file_path() -> Path:
    """Return the path of the persistent MCP token file."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "verity" / DEFAULT_TOKEN_FILENAME


def _read_token_file(path: Path) -> str:
    if path.is_symlink():
        raise PermissionError(
            f"Refusing to read symlinked MCP token file: {path}"
        )
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow)
    except OSError:
        return ""
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        try:
            return handle.read().strip()
        except OSError:
            return ""


def _write_token_file(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError(
            f"Refusing to write symlinked MCP token file: {path}"
        )
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow,
        0o600,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def resolve_mcp_auth_token(
    explicit_token: str | None = None,
    *,
    create_if_missing: bool = True,
) -> str:
    """Resolve the MCP bearer token using deterministic precedence.

    Precedence: explicit argument -> ``VERITY_MCP_TOKEN`` ->
    ``VERITY_MCP_AUTH_TOKEN`` -> ``~/.config/verity/mcp_token`` (auto-created
    with ``0600`` permissions when ``create_if_missing`` is True).
    """
    if explicit_token is not None:
        stripped = explicit_token.strip()
        if stripped:
            return stripped
    for env_name in ("VERITY_MCP_TOKEN", "VERITY_MCP_AUTH_TOKEN"):
        value = os.environ.get(env_name)
        if value and value.strip():
            return value.strip()
    path = token_file_path()
    existing = _read_token_file(path)
    if existing:
        return existing
    if not create_if_missing:
        return ""
    token = secrets.token_urlsafe(32)
    _write_token_file(path, token)
    return token
