"""Locked ATDD tests for M60 / TASK-117-FREE."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from verity import cli
from verity.discovery.config_scanner import strip_jsonc_comments
from verity.discovery.models import LiveServerCapability
from verity.discovery.transports.stdio import StdioDiscoveryTransport

_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _loads_jsonc(text: str) -> Any:
    """Parse JSONC that may contain trailing commas."""
    stripped = strip_jsonc_comments(text)
    stripped = _TRAILING_COMMA_RE.sub(r"\1", stripped)
    return json.loads(stripped)


def _patch_healthy_stdio(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        StdioDiscoveryTransport,
        "inspect",
        lambda self, config: LiveServerCapability(
            server_name=config.server_name,
            is_responsive=True,
        ),
    )


def _command_parts(result: Any) -> tuple[str, list[str], str | None]:
    if isinstance(result, dict):
        command = str(result.get("command", ""))
        args = [str(arg) for arg in result.get("args", [])]
        warning = result.get("warning") or result.get("warnings")
    else:
        command = str(getattr(result, "command", ""))
        args = [str(arg) for arg in getattr(result, "args", [])]
        warning = getattr(result, "warning", None) or getattr(
            result, "warnings", None
        )
    if warning is None:
        warning_text = None
    elif isinstance(warning, str):
        warning_text = warning
    else:
        warning_text = " ".join(str(item) for item in warning)
    return command, args, warning_text


def test_jsonc_install_preserves_comments_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-60.1: JSONC install preserves comments/URLs and rollback restores bytes."""
    from verity.onboarding.jsonc_patcher import (
        set_top_level_jsonc_key,
        tokenize_jsonc,
    )

    sample = (
        "{\n"
        "  // line comment\n"
        "  /* block\n"
        "     comment */\n"
        '  "url": "https://example.com/mcp // not a comment",\n'
        '  "trailing": true,\n'
        "}\n"
    )
    tokens = list(tokenize_jsonc(sample))
    assert tokens
    assert any(
        "https://example.com/mcp // not a comment" in str(token)
        for token in tokens
    )

    updated = set_top_level_jsonc_key(sample, "theme", "dark")
    assert "  // line comment" in updated
    assert "/* block\n     comment */" in updated
    assert '"https://example.com/mcp // not a comment"' in updated
    parsed_updated = _loads_jsonc(updated)
    assert parsed_updated["url"] == "https://example.com/mcp // not a comment"
    assert parsed_updated["theme"] == "dark"

    with pytest.raises((ValueError, SyntaxError)):
        set_top_level_jsonc_key('{"unterminated": ', "theme", "dark")

    workspace = tmp_path / "repo"
    cursor_dir = workspace / ".cursor"
    cursor_dir.mkdir(parents=True)
    config_path = cursor_dir / "mcp.json"
    original = (
        "{\n"
        "  // Cursor MCP config\n"
        "  /* keep\n"
        "     this block */\n"
        '  "mcpServers": {\n'
        "    // existing remote server\n"
        '    "remote": {\n'
        '      "url": "https://example.com/mcp // not a comment"\n'
        "    },\n"
        "  },\n"
        "}\n"
    )
    original_bytes = original.encode("utf-8")
    config_path.write_bytes(original_bytes)

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.chdir(workspace)
    _patch_healthy_stdio(monkeypatch)

    rc_install = cli.main(
        ["mcp", "install", "--client", "cursor", "--scope", "project"]
    )
    assert rc_install == 0

    installed_text = config_path.read_text(encoding="utf-8")
    assert "// Cursor MCP config" in installed_text
    assert "/* keep\n     this block */" in installed_text
    assert "// existing remote server" in installed_text
    assert '"url": "https://example.com/mcp // not a comment"' in installed_text
    assert installed_text.count('"verity"') == 1

    manifests = sorted(workspace.glob(".verity/backups/*/manifest.json"))
    assert manifests, "expected atomic backup manifest"
    manifest_text = manifests[-1].read_text(encoding="utf-8")
    expected_digest = hashlib.sha256(original_bytes).hexdigest()
    assert expected_digest in manifest_text
    assert re.search(r"\b[0-9a-f]{64}\b", manifest_text)

    installed_bytes = config_path.read_bytes()
    rc_again = cli.main(
        ["mcp", "install", "--client", "cursor", "--scope", "project"]
    )
    assert rc_again == 0
    assert config_path.read_bytes() == installed_bytes
    assert config_path.read_text(encoding="utf-8").count('"verity"') == 1

    rc_rollback = cli.main(["mcp", "rollback"])
    assert rc_rollback == 0
    assert config_path.read_bytes() == original_bytes


def test_resolve_durable_mcp_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-60.2: Durable command resolution never emits a bare fragile `verity`."""
    from verity.onboarding.controller import resolve_durable_mcp_command

    base_prefix = str(tmp_path / "base")
    venv_dir = tmp_path / ".venv"
    venv_python = venv_dir / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(venv_python))
    monkeypatch.setattr(sys, "prefix", str(venv_dir))
    monkeypatch.setattr(sys, "base_prefix", base_prefix)
    monkeypatch.setattr(shutil, "which", lambda name: None)

    command, args, _ = _command_parts(resolve_durable_mcp_command())
    assert os.path.isabs(command)
    assert Path(command).resolve() == venv_python.resolve()
    assert args == ["-m", "verity.mcp_server"]
    assert command != "verity"

    pipx_venv = tmp_path / "pipx" / "venvs" / "verity"
    pipx_python = pipx_venv / "bin" / "python"
    pipx_python.parent.mkdir(parents=True)
    pipx_python.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(pipx_python))
    monkeypatch.setattr(sys, "prefix", str(pipx_venv))
    monkeypatch.setattr(sys, "base_prefix", base_prefix)

    pipx_command, pipx_args, _ = _command_parts(resolve_durable_mcp_command())
    assert os.path.isabs(pipx_command)
    assert Path(pipx_command).resolve() == pipx_python.resolve()
    assert pipx_args == ["-m", "verity.mcp_server"]
    assert pipx_command != "verity"

    uvx_venv = tmp_path / "uv" / "archive" / "verity"
    uvx_python = uvx_venv / "bin" / "python"
    uvx_python.parent.mkdir(parents=True)
    uvx_python.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(uvx_python))
    monkeypatch.setattr(sys, "prefix", str(uvx_venv))
    monkeypatch.setattr(sys, "base_prefix", base_prefix)
    capsys.readouterr()

    uvx_command, uvx_args, uvx_warning = _command_parts(
        resolve_durable_mcp_command()
    )
    captured = capsys.readouterr()
    combined = (captured.out + captured.err + (uvx_warning or "")).lower()
    assert "uv" in combined or "ephemeral" in combined
    assert os.path.isabs(uvx_command)
    assert uvx_command != "verity"
    assert uvx_args == ["-m", "verity.mcp_server"]

    system_python = tmp_path / "usr" / "bin" / "python3"
    system_python.parent.mkdir(parents=True)
    system_python.write_text("", encoding="utf-8")
    verity_bin = tmp_path / "usr" / "local" / "bin" / "verity"
    verity_bin.parent.mkdir(parents=True)
    verity_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(system_python))
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "usr"))
    monkeypatch.setattr(sys, "base_prefix", str(tmp_path / "usr"))
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: str(verity_bin) if name == "verity" else None,
    )

    path_command, _, _ = _command_parts(resolve_durable_mcp_command())
    assert os.path.isabs(path_command)
    assert path_command != "verity"
    assert Path(path_command).resolve() == verity_bin.resolve()


def test_project_scope_never_writes_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-60.3: --scope project never writes outside the workspace tree."""
    workspace = tmp_path / "repo"
    workspace.mkdir()
    fake_home = tmp_path / "home"
    fake_home.mkdir()

    home_cursor = fake_home / ".cursor" / "mcp.json"
    home_cursor.parent.mkdir(parents=True)
    home_cursor_bytes = b'{"mcpServers": {"home": {"command": "home"}}}\n'
    home_cursor.write_bytes(home_cursor_bytes)

    claude_config = (
        fake_home
        / "Library"
        / "Application Support"
        / "Claude"
        / "claude_desktop_config.json"
    )
    claude_config.parent.mkdir(parents=True)
    claude_bytes = b'{"mcpServers": {}}\n'
    claude_config.write_bytes(claude_bytes)

    home_snapshot = {
        path.relative_to(fake_home): path.read_bytes()
        for path in fake_home.rglob("*")
        if path.is_file()
    }

    monkeypatch.chdir(workspace)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    _patch_healthy_stdio(monkeypatch)

    rc = cli.main(["mcp", "install"])
    assert rc == 0

    project_candidates = (
        workspace / ".mcp.json",
        workspace / ".cursor" / "mcp.json",
        workspace / ".vscode" / "mcp.json",
    )
    assert any(path.is_file() for path in project_candidates)

    after_home_snapshot = {
        path.relative_to(fake_home): path.read_bytes()
        for path in fake_home.rglob("*")
        if path.is_file()
    }
    assert after_home_snapshot == home_snapshot
    assert home_cursor.read_bytes() == home_cursor_bytes
    assert claude_config.read_bytes() == claude_bytes


def test_fix_dry_run_and_client_aware_strategies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-60.4: `fix` defaults to dry-run and uses host-aware strategies."""
    workspace = tmp_path / "repo"
    workspace.mkdir()
    vscode_dir = workspace / ".vscode"
    vscode_dir.mkdir()
    cfg_path = vscode_dir / "mcp.json"
    secret = "sk-test-secret-12345"
    original_payload = {
        "servers": {
            "fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                "env": {"API_KEY": secret},
            }
        }
    }
    original_text = json.dumps(original_payload, indent=2) + "\n"
    original_bytes = original_text.encode("utf-8")
    cfg_path.write_bytes(original_bytes)
    (workspace / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)

    rc_dry = cli.main(
        [
            "fix",
            "--config-file",
            str(cfg_path),
            "--strategy",
            "externalize-secrets",
        ]
    )
    out_dry = capsys.readouterr()
    assert rc_dry == 0
    assert cfg_path.read_bytes() == original_bytes
    assert secret not in (out_dry.out + out_dry.err)

    rc_apply = cli.main(
        [
            "fix",
            "--config-file",
            str(cfg_path),
            "--apply",
            "--strategy",
            "externalize-secrets",
        ]
    )
    out_apply = capsys.readouterr()
    assert rc_apply == 0
    applied_text = cfg_path.read_text(encoding="utf-8")
    assert "${env:API_KEY}" in applied_text
    assert "${API_KEY}" not in applied_text
    combined_apply = (out_apply.out + out_apply.err).lower()
    assert "gitignore" in combined_apply
    assert "source" in combined_apply

    cfg_path.write_bytes(original_bytes)
    for env_file in workspace.glob(".env*"):
        if env_file.is_file():
            env_file.unlink()
    rc_write = cli.main(
        [
            "fix",
            "--config-file",
            str(cfg_path),
            "--write",
            "--strategy",
            "externalize-secrets",
        ]
    )
    capsys.readouterr()
    assert rc_write == 0
    assert "${env:API_KEY}" in cfg_path.read_text(encoding="utf-8")

    pin_cfg = workspace / "mcp.json"
    pin_payload = {
        "mcpServers": {
            "fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem"],
            }
        }
    }
    pin_bytes = (json.dumps(pin_payload, indent=2) + "\n").encode("utf-8")
    pin_cfg.write_bytes(pin_bytes)

    rc_pin = cli.main(
        [
            "fix",
            "--config-file",
            str(pin_cfg),
            "--apply",
            "--strategy",
            "pin-versions",
        ]
    )
    capsys.readouterr()
    assert rc_pin != 0 or pin_cfg.read_bytes() == pin_bytes
