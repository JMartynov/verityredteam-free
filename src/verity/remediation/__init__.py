"""`verity fix` remediation engine (Free strategies and Pro gating)."""

from __future__ import annotations

import contextlib
import json
import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from verity.discovery.config_scanner import strip_jsonc_comments

__all__ = [
    "FREE_STRATEGIES",
    "PRO_STRATEGIES",
    "append_env_file",
    "apply_strategies",
    "externalize_secrets",
    "harden_config",
    "load_config",
    "pin_versions",
    "serialize_config",
]

FREE_STRATEGIES: tuple[str, ...] = (
    "pin-versions",
    "externalize-secrets",
    "harden-config",
)

PRO_STRATEGIES: tuple[str, ...] = (
    "ast-sql",
    "ast-guard",
    "remediate-pr",
)

_KNOWN_PACKAGE_VERSIONS: dict[str, str] = {
    "@modelcontextprotocol/server-filesystem": "0.6.2",
    "@modelcontextprotocol/server-git": "0.6.2",
    "@modelcontextprotocol/server-github": "0.6.2",
    "@modelcontextprotocol/server-memory": "0.6.2",
    "@modelcontextprotocol/server-slack": "0.6.2",
    "@modelcontextprotocol/server-everything": "0.6.2",
    "@modelcontextprotocol/server-sequential-thinking": "0.6.2",
}

_PACKAGE_ARG_RE = re.compile(r"^(@[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")

_SECRET_KEY_RE = re.compile(
    r"(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY|"
    r"ACCESS[_-]?KEY|CLIENT[_-]?SECRET)",
    re.IGNORECASE,
)

_SECRET_VALUE_RE = re.compile(
    r"^(?:"
    r"sk-[A-Za-z0-9_-]{8,}"
    r"|ghp_[A-Za-z0-9]{8,}"
    r"|gho_[A-Za-z0-9]{8,}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}"
    r"|AKIA[0-9A-Z]{12,}"
    r")$"
)


def _server_entries(data: dict[str, Any]) -> dict[str, Any] | None:
    """Return the MCP server mapping for either config dialect."""
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        return servers
    servers = data.get("servers")
    if isinstance(servers, dict):
        return servers
    return None


def _is_vscode_config(
    data: dict[str, Any], config_path: Path | str | None
) -> bool:
    if isinstance(data.get("servers"), dict) and "mcpServers" not in data:
        return True
    if config_path is not None:
        parts = [part.lower() for part in Path(config_path).parts]
        if ".vscode" in parts:
            return True
    return False


def load_config(path: Path | str) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    parsed = json.loads(strip_jsonc_comments(text))
    if not isinstance(parsed, dict):
        raise ValueError("Config root must be a JSON object")
    return parsed


def serialize_config(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2) + "\n"


def pin_versions(data: dict[str, Any]) -> dict[str, Any]:
    servers = _server_entries(data)
    if servers is None:
        return data
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        args = server.get("args")
        if not isinstance(args, list):
            continue
        server["args"] = [_pin_arg(arg) for arg in args]
    return data


def _pin_arg(arg: Any) -> Any:
    if not isinstance(arg, str):
        return arg
    if _PACKAGE_ARG_RE.match(arg):
        version = _KNOWN_PACKAGE_VERSIONS.get(arg)
        if version is None:
            return arg
        return f"{arg}@{version}"
    return arg


def _unpinned_scoped_packages(data: dict[str, Any]) -> list[str]:
    servers = _server_entries(data)
    if servers is None:
        return []
    unpinned: list[str] = []
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        args = server.get("args")
        if not isinstance(args, list):
            continue
        for arg in args:
            if not isinstance(arg, str):
                continue
            if not _PACKAGE_ARG_RE.match(arg):
                continue
            if arg in _KNOWN_PACKAGE_VERSIONS:
                continue
            if arg not in unpinned:
                unpinned.append(arg)
    return unpinned


def externalize_secrets(
    data: dict[str, Any],
    *,
    vscode: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    secrets: dict[str, str] = {}
    servers = _server_entries(data)
    if servers is None:
        return data, secrets
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        env = server.get("env")
        if not isinstance(env, dict):
            continue
        for key, value in list(env.items()):
            if not isinstance(value, str):
                continue
            if not _is_secret(str(key), value):
                continue
            if value.startswith("${") and value.endswith("}"):
                continue
            secrets[str(key)] = value
            if vscode:
                env[key] = f"${{env:{key}}}"
            else:
                env[key] = "${" + str(key) + "}"
    return data, secrets


def _is_secret(key: str, value: str) -> bool:
    if _SECRET_KEY_RE.search(key):
        return True
    return bool(_SECRET_VALUE_RE.match(value))


def harden_config(data: dict[str, Any]) -> dict[str, Any]:
    servers = _server_entries(data)
    if servers is None:
        return data
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        url = server.get("url")
        if isinstance(url, str) and url.lower().startswith("http://"):
            server["url"] = "https://" + url[len("http://"):]
    return data


def append_env_file(path: Path, secrets: dict[str, str]) -> None:
    existing_lines: list[str] = []
    existing_keys: set[str] = set()
    if path.exists():
        existing_lines = path.read_text(encoding="utf-8").splitlines()
        for line in existing_lines:
            stripped = line.strip()
            if "=" in stripped and not stripped.startswith("#"):
                existing_keys.add(stripped.split("=", 1)[0].strip())
    new_lines = list(existing_lines)
    for key, value in secrets.items():
        if key in existing_keys:
            continue
        new_lines.append(f"{key}={value}")
    payload = "\n".join(new_lines) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload, encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def _relative_env_entry(workspace: Path, env_file: Path) -> str:
    try:
        rel = env_file.resolve().relative_to(workspace.resolve())
    except (OSError, ValueError):
        return env_file.name
    return rel.as_posix()


def _append_gitignore(workspace: Path, env_file: Path) -> None:
    entry = _relative_env_entry(workspace, env_file)
    gitignore = workspace / ".gitignore"
    lines: list[str] = []
    if gitignore.exists():
        lines = gitignore.read_text(encoding="utf-8").splitlines()
    existing = {line.strip() for line in lines}
    if entry in existing or env_file.name in existing:
        return
    new_lines = [*lines, entry]
    gitignore.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def _is_gitignored(workspace: Path, env_file: Path) -> bool:
    gitignore = workspace / ".gitignore"
    if not gitignore.exists():
        return False
    entry = _relative_env_entry(workspace, env_file)
    patterns = {
        line.strip()
        for line in gitignore.read_text(encoding="utf-8").splitlines()
    }
    return entry in patterns or env_file.name in patterns


def apply_strategies(
    data: dict[str, Any],
    strategies: Sequence[str],
    *,
    workspace: Path,
    write: bool = True,
    env_file: Path | None = None,
    config_path: Path | str | None = None,
    strict_pin: bool = False,
) -> tuple[dict[str, Any], list[str], list[str]]:
    applied: list[str] = []
    messages: list[str] = []
    vscode = _is_vscode_config(data, config_path)
    for name in strategies:
        if name == "pin-versions":
            if strict_pin:
                messages.append(
                    "pin-versions: no deterministic version resolution "
                    "available; leaving versions unchanged."
                )
                applied.append(name)
                continue
            pin_versions(data)
            for pkg in _unpinned_scoped_packages(data):
                messages.append(
                    f"UNPINNED (offline: exact safe version unknown): {pkg}"
                )
            applied.append(name)
        elif name == "externalize-secrets":
            _, secrets = externalize_secrets(data, vscode=vscode)
            if write and secrets:
                target_env = env_file or (workspace / ".env.verity")
                already_ignored = _is_gitignored(workspace, target_env)
                append_env_file(target_env, secrets)
                _append_gitignore(workspace, target_env)
                if not already_ignored:
                    messages.append(
                        f"Added {target_env.name} to .gitignore "
                        "(gitignore updated to protect the env file)."
                    )
                messages.append(
                    "NOTE: MCP hosts do not auto-source .env files; "
                    "`source` the env file (or export its variables) "
                    "before launching the host."
                )
            applied.append(name)
        elif name == "harden-config":
            harden_config(data)
            applied.append(name)
    return data, applied, messages
