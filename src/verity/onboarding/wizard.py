"""`verity init` scaffolding and MCP registration wizard."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from verity.onboarding.controller import resolve_durable_mcp_command
from verity.onboarding.jsonc_patcher import JsoncPatcher
from verity.onboarding.skill_template import (
    AGENTS_MD_SECTION,
    VERITY_SKILL_MD,
    VERITY_SKILL_REL_PATH,
)

__all__ = ["run_init"]


_DEFAULT_VERITY_TOML = """# Verity project configuration
[project]
name = "{name}"

[scan]
fail_on_severity = "HIGH"
"""

_DEFAULT_VERITY_IGNORE = """# Files and directories excluded from Verity scans
.env
.env.*
.venv/
node_modules/
dist/
build/
"""

_DEFAULT_POLICIES_YAML = """# Verity agent policy scaffold
version: 1
policies: []
"""

_AGENTS_MARKER_RE = re.compile(r"(?m)^## Verity Security Scanner\s*$")


def run_init(
    *,
    workspace_root: Path,
    all_clients: bool = False,
    workspace_only: bool = False,
    non_interactive: bool = False,
    assume_yes: bool = False,
    register_mcp: bool = False,
    auto_approve: bool = False,
    no_skill: bool = False,
    update_agents_md: bool = False,
) -> int:
    root = Path(workspace_root)
    root.mkdir(parents=True, exist_ok=True)
    _scaffold_project(root, no_skill=no_skill)
    if update_agents_md:
        _update_agents_md(root)
    if register_mcp:
        _register_mcp(root)
    return 0


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except Exception:
        return False


def _scaffold_project(root: Path, *, no_skill: bool = False) -> None:
    project_name = _safe_toml_string(root.name or "verity-project")
    _write_if_missing(
        root / "verity.toml",
        _DEFAULT_VERITY_TOML.format(name=project_name),
    )
    _write_if_missing(root / ".verityignore", _DEFAULT_VERITY_IGNORE)
    _write_if_missing(
        root / ".agents" / "policies.yaml",
        _DEFAULT_POLICIES_YAML,
    )
    if not no_skill:
        _write_if_missing(root / VERITY_SKILL_REL_PATH, VERITY_SKILL_MD)


def _update_agents_md(root: Path) -> None:
    path = root / "AGENTS.md"
    section_bytes = AGENTS_MD_SECTION.encode("utf-8")
    if path.exists():
        existing = path.read_bytes()
        if _AGENTS_MARKER_RE.search(
            existing.decode("utf-8", errors="replace")
        ):
            return
        separator = b"\n" if existing and not existing.endswith(b"\n") else b""
        path.write_bytes(existing + separator + b"\n" + section_bytes)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(section_bytes)


def _register_mcp(root: Path) -> None:
    settings_path = root / ".vscode" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    if not settings_path.exists():
        settings_path.write_text("{}\n", encoding="utf-8")
    patcher = JsoncPatcher()
    resolved = resolve_durable_mcp_command()
    patcher.inject_server(
        settings_path,
        server_name="verity",
        server_config={
            "command": resolved["command"],
            "args": list(resolved["args"]),
        },
    )


def _write_if_missing(path: Path, content: str) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _safe_toml_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
