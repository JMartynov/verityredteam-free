"""Locked ATDD tests for M76 (TASK-133-FREE): 15-client MCP config parity & command unwrapping."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.discovery.models import ClientType, DiscoveredServerConfig


def test_zed_nested_command_unwrapping(tmp_path: Path) -> None:
    """AC-76.1: Zed context_servers unwraps nested command dicts into str, args, and env_keys."""
    zed_config = tmp_path / "settings.json"
    zed_config.write_text(
        json.dumps(
            {
                "context_servers": {
                    "valid-zed-srv": {
                        "command": {
                            "path": "/usr/bin/npx",
                            "args": ["-y", "srv"],
                            "env": {"API_KEY": "secret"},
                        }
                    },
                    "empty-cmd-srv": {
                        "command": {},
                    },
                    "missing-path-srv": {
                        "command": {"args": ["--foo"]},
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    discovered = MultiClientConfigScanner.parse_config_file(
        zed_config, client_type=ClientType.ZED
    )
    by_name: dict[str, DiscoveredServerConfig] = {cfg.server_name: cfg for cfg in discovered}

    valid = by_name["valid-zed-srv"]
    assert isinstance(valid.command, str)
    assert valid.command == "/usr/bin/npx"
    assert valid.args == ("-y", "srv")
    assert "API_KEY" in valid.env_keys
    assert valid.command.lower() == "/usr/bin/npx"

    # Negative controls: empty or malformed command dicts must produce command=None (never a dict)
    for bad_name in ("empty-cmd-srv", "missing-path-srv"):
        bad_cfg = by_name[bad_name]
        assert bad_cfg.command is None
        assert not isinstance(bad_cfg.command, dict)
        if bad_cfg.command:
            _ = bad_cfg.command.lower()


def test_15_client_os_path_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-76.2: Cross-OS client path resolution covers Linux Claude Desktop and Windows Zed/Goose."""
    base_home = tmp_path / "home"
    work_dir = tmp_path / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(work_dir)

    # Linux parity: ~/.config/claude-desktop/config.json + legacy ~/.config/Claude/claude_desktop_config.json
    monkeypatch.setattr("platform.system", lambda: "Linux")
    linux_paths = MultiClientConfigScanner.get_standard_client_paths(base_home=base_home)
    claude_linux = linux_paths[ClientType.CLAUDE_DESKTOP]
    assert base_home / ".config" / "claude-desktop" / "config.json" in claude_linux
    assert base_home / ".config" / "Claude" / "claude_desktop_config.json" in claude_linux

    # Windows parity: %LOCALAPPDATA%\Zed\settings.json and %LOCALAPPDATA%\goose\config.yaml
    local_appdata = tmp_path / "AppData" / "Local"
    roaming_appdata = tmp_path / "AppData" / "Roaming"
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.setenv("LOCALAPPDATA", str(local_appdata))
    monkeypatch.setenv("APPDATA", str(roaming_appdata))

    win_paths = MultiClientConfigScanner.get_standard_client_paths(base_home=base_home)
    assert local_appdata / "Zed" / "settings.json" in win_paths[ClientType.ZED]
    assert local_appdata / "goose" / "config.yaml" in win_paths[ClientType.GOOSE]

    # Paired control: non-existent paths return empty results without raising
    discovered, scanned_files = MultiClientConfigScanner.scan_all(base_home=base_home)
    assert discovered == []
    assert scanned_files == []


def test_cursor_and_vscode_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-76.3: VS Code nested command unwrapping and Cursor project-local discovery without duplicates."""
    # VS Code / Copilot nested command dict unwrapping
    vscode_config = tmp_path / "vscode_mcp.json"
    vscode_config.write_text(
        json.dumps(
            {
                "servers": {
                    "copilot-srv": {
                        "command": {
                            "command": "uvx",
                            "args": ["mcp-server"],
                            "env": {"TOKEN": "abc"},
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    vscode_discovered = MultiClientConfigScanner.parse_config_file(
        vscode_config, client_type=ClientType.VSCODE
    )
    assert len(vscode_discovered) == 1
    copilot_cfg = vscode_discovered[0]
    assert isinstance(copilot_cfg.command, str)
    assert copilot_cfg.command == "uvx"
    assert copilot_cfg.args == ("mcp-server",)
    assert "TOKEN" in copilot_cfg.env_keys

    # Project-local <cwd>/.cursor/mcp.json discovery under ClientType.CURSOR
    project_dir = tmp_path / "project"
    cursor_project_cfg = project_dir / ".cursor" / "mcp.json"
    cursor_project_cfg.parent.mkdir(parents=True, exist_ok=True)
    cursor_project_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "cursor-local-srv": {
                        "command": "npx",
                        "args": ["-y", "cursor-mcp"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    empty_home = tmp_path / "empty_home"
    empty_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(project_dir)

    cursor_only, cursor_files = MultiClientConfigScanner.scan_all(
        target_clients=[ClientType.CURSOR],
        base_home=empty_home,
    )
    assert len(cursor_only) == 1
    assert cursor_only[0].server_name == "cursor-local-srv"
    assert cursor_only[0].client_type == ClientType.CURSOR
    assert len(cursor_files) == 1
    assert Path(cursor_files[0]) == cursor_project_cfg.resolve()

    # Control: scan_all() across all clients (CURSOR + WORKSPACE) deduplicates shared paths
    all_discovered, all_files = MultiClientConfigScanner.scan_all(base_home=empty_home)
    matching = [d for d in all_discovered if d.server_name == "cursor-local-srv"]
    assert len(matching) == 1
    assert all_files.count(str(cursor_project_cfg.resolve())) == 1
