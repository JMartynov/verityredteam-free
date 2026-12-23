"""Deterministic tests for onboarding JSONC patchers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from verity.onboarding import (
    ClaudeDesktopPatcher,
    JsoncPatcher,
    VsCodeCopilotPatcher,
)

_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _loads_jsonc(text: str) -> dict[str, Any]:
    return json.loads(_COMMENT_RE.sub("", text))


def test_claude_desktop_creates_missing_config(tmp_path: Path) -> None:
    config_path = tmp_path / "Claude" / "claude_desktop_config.json"
    server_config = {"command": "verity", "args": ["serve"]}

    result = ClaudeDesktopPatcher().patch(
        config_path=config_path,
        server_config=server_config,
    )

    assert result.changed is True
    assert result.config_path == config_path
    assert result.backup_path is None
    data = json.loads(config_path.read_text(encoding="utf-8"))
    assert data["mcpServers"]["verity"] == server_config
    assert result.report.scanned_file == str(config_path)


def test_claude_desktop_preserves_comments_and_unrelated_entries(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "claude_desktop_config.json"
    original = (
        "{\n"
        "  // Leading comment\n"
        '  "mcpServers": {\n'
        "    /* Existing server */\n"
        '    "other": {"command": "other"}\n'
        "  },\n"
        "  // Trailing comment\n"
        '  "theme": "dark"\n'
        "}\n"
    )
    config_path.write_text(original, encoding="utf-8")
    server_config = {"command": "verity", "args": ["serve"]}

    result = ClaudeDesktopPatcher().patch(
        config_path=config_path,
        server_config=server_config,
    )

    assert result.changed is True
    updated = config_path.read_text(encoding="utf-8")
    lines = updated.splitlines()
    assert "  // Leading comment" in lines
    assert "    /* Existing server */" in lines
    assert "  // Trailing comment" in lines
    data = _loads_jsonc(updated)
    assert data["mcpServers"]["other"] == {"command": "other"}
    assert data["mcpServers"]["verity"] == server_config
    assert data["theme"] == "dark"


def test_claude_desktop_is_idempotent(tmp_path: Path) -> None:
    config_path = tmp_path / "claude_desktop_config.json"
    config_path.write_text('{\n  "mcpServers": {}\n}\n', encoding="utf-8")
    patcher = ClaudeDesktopPatcher()
    server_config = {"command": "verity", "args": ["serve"]}

    first = patcher.patch(
        config_path=config_path, server_config=server_config
    )
    assert first.changed is True
    first_bytes = config_path.read_bytes()
    backups_before = sorted(
        path.name for path in config_path.parent.glob("*.verity.bak.*")
    )

    second = patcher.patch(
        config_path=config_path, server_config=server_config
    )

    assert second.changed is False
    assert second.backup_path is None
    assert config_path.read_bytes() == first_bytes
    assert (
        sorted(
            path.name
            for path in config_path.parent.glob("*.verity.bak.*")
        )
        == backups_before
    )


def test_claude_desktop_backup_and_restore(tmp_path: Path) -> None:
    config_path = tmp_path / "claude_desktop_config.json"
    original = b'{\n  "mcpServers": {"other": {"command": "other"}}\n}\n'
    config_path.write_bytes(original)
    patcher = ClaudeDesktopPatcher()

    result = patcher.patch(
        config_path=config_path,
        server_config={"command": "verity", "args": ["serve"]},
    )

    assert result.changed is True
    assert result.backup_path is not None
    assert result.backup_path.read_bytes() == original
    patcher.restore(result.backup_path, config_path)
    assert config_path.read_bytes() == original


def test_claude_desktop_updates_existing_server_config(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "claude_desktop_config.json"
    config_path.write_text(
        "{\n"
        '  "mcpServers": {\n'
        "    // keep this comment\n"
        '    "verity": {"command": "verity", "args": ["old"]}\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    patcher = ClaudeDesktopPatcher()
    new_config = {"command": "verity", "args": ["serve"]}

    result = patcher.patch(
        config_path=config_path, server_config=new_config
    )

    assert result.changed is True
    updated = config_path.read_text(encoding="utf-8")
    assert "// keep this comment" in updated
    assert _loads_jsonc(updated)["mcpServers"]["verity"] == new_config
    rerun = patcher.patch(
        config_path=config_path, server_config=new_config
    )
    assert rerun.changed is False


def test_claude_desktop_report_detects_inline_secret(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "claude_desktop_config.json"
    server_config = {
        "command": "verity",
        "args": ["serve"],
        "env": {"API_KEY": "sk-live-1234567890abcdef"},
    }

    result = ClaudeDesktopPatcher().patch(
        config_path=config_path,
        server_config=server_config,
        create_backup=False,
    )

    assert result.report.discovered_servers == ("verity",)
    assert result.report.is_safe is False
    assert any(
        finding.issue_id == "STATIC-SECRET-INLINE-001"
        for finding in result.report.findings
    )


def test_vscode_mcp_json_creates_and_patches_servers(
    tmp_path: Path,
) -> None:
    mcp_path = tmp_path / ".vscode" / "mcp.json"
    patcher = VsCodeCopilotPatcher()
    server_config = {"command": "verity", "args": ["serve"]}

    created = patcher.patch_mcp_json(mcp_path, "verity", server_config)

    assert created.changed is True
    assert created.path == mcp_path
    assert created.backup_path is None
    data = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert data["servers"]["verity"] == server_config
    assert "mcpServers" not in data

    mcp_path.write_text(
        "{\n"
        '  "servers": {\n'
        '    "other": {"command": "other"}\n'
        "  },\n"
        '  "inputs": []\n'
        "}\n",
        encoding="utf-8",
    )
    updated = patcher.patch_mcp_json(mcp_path, "verity", server_config)

    assert updated.changed is True
    assert updated.backup_path is not None
    data = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert data["servers"]["other"] == {"command": "other"}
    assert data["servers"]["verity"] == server_config
    assert data["inputs"] == []


def test_vscode_preserves_comments(tmp_path: Path) -> None:
    vscode_dir = tmp_path / ".vscode"
    vscode_dir.mkdir()
    mcp_path = vscode_dir / "mcp.json"
    mcp_path.write_text(
        "{\n"
        "  // mcp comment\n"
        "  /* block comment */\n"
        '  "servers": {\n'
        '    "other": {"command": "other"}\n'
        "  },\n"
        '  "inputs": []\n'
        "}\n",
        encoding="utf-8",
    )
    settings_path = vscode_dir / "settings.json"
    settings_path.write_text(
        "{\n"
        "  // settings comment\n"
        "  /* another block */\n"
        '  "editor.fontSize": 14\n'
        "}\n",
        encoding="utf-8",
    )
    patcher = VsCodeCopilotPatcher()

    patcher.patch_mcp_json(mcp_path, "verity", {"command": "verity"})
    patcher.patch_settings_json(
        settings_path, {"chat.mcp.discovery.enabled": True}
    )

    mcp_text = mcp_path.read_text(encoding="utf-8")
    mcp_lines = mcp_text.splitlines()
    assert "  // mcp comment" in mcp_lines
    assert "  /* block comment */" in mcp_lines
    mcp_data = _loads_jsonc(mcp_text)
    assert mcp_data["servers"]["other"] == {"command": "other"}

    settings_text = settings_path.read_text(encoding="utf-8")
    settings_lines = settings_text.splitlines()
    assert "  // settings comment" in settings_lines
    assert "  /* another block */" in settings_lines
    settings_data = _loads_jsonc(settings_text)
    assert settings_data["editor.fontSize"] == 14
    assert settings_data["chat.mcp.discovery.enabled"] is True


def test_vscode_settings_merge_keeps_unrelated(tmp_path: Path) -> None:
    settings_path = tmp_path / ".vscode" / "settings.json"
    settings_path.parent.mkdir(parents=True)
    settings_path.write_text(
        '{\n  // keep\n  "editor.fontSize": 14\n}\n',
        encoding="utf-8",
    )
    updates = {
        "chat.mcp.discovery.enabled": True,
        "chat.mcp.autoApprove": ["verity"],
    }

    result = VsCodeCopilotPatcher().patch_settings_json(
        settings_path, updates
    )

    assert result.changed is True
    updated = settings_path.read_text(encoding="utf-8")
    assert "// keep" in updated
    data = _loads_jsonc(updated)
    assert data["editor.fontSize"] == 14
    assert data["chat.mcp.discovery.enabled"] is True
    assert data["chat.mcp.autoApprove"] == ["verity"]


def test_vscode_workspace_is_idempotent(tmp_path: Path) -> None:
    vscode_dir = tmp_path / ".vscode"
    vscode_dir.mkdir()
    (vscode_dir / "mcp.json").write_text(
        '{\n  "servers": {}\n}\n', encoding="utf-8"
    )
    (vscode_dir / "settings.json").write_text(
        '{\n  "editor.tabSize": 2\n}\n', encoding="utf-8"
    )
    patcher = VsCodeCopilotPatcher()
    server_config = {"command": "verity", "args": ["serve"]}
    updates = {"chat.mcp.discovery.enabled": True}

    first = patcher.patch_workspace(
        tmp_path,
        server_config=server_config,
        auto_approve_settings=updates,
    )

    assert first.mcp_config.changed is True
    assert first.settings_config is not None
    assert first.settings_config.changed is True
    mcp_bytes = (vscode_dir / "mcp.json").read_bytes()
    settings_bytes = (vscode_dir / "settings.json").read_bytes()
    backups_before = sorted(
        path.name for path in vscode_dir.glob("*.verity.bak.*")
    )
    assert len(backups_before) == 2

    second = patcher.patch_workspace(
        tmp_path,
        server_config=server_config,
        auto_approve_settings=updates,
    )

    assert second.mcp_config.changed is False
    assert second.mcp_config.backup_path is None
    assert second.settings_config is not None
    assert second.settings_config.changed is False
    assert second.settings_config.backup_path is None
    assert (vscode_dir / "mcp.json").read_bytes() == mcp_bytes
    assert (vscode_dir / "settings.json").read_bytes() == settings_bytes
    assert (
        sorted(
            path.name for path in vscode_dir.glob("*.verity.bak.*")
        )
        == backups_before
    )


def test_vscode_backup_and_restore(tmp_path: Path) -> None:
    vscode_dir = tmp_path / ".vscode"
    vscode_dir.mkdir()
    mcp_path = vscode_dir / "mcp.json"
    original_mcp = b'{\n  "servers": {"other": {"command": "other"}}\n}\n'
    mcp_path.write_bytes(original_mcp)
    settings_path = vscode_dir / "settings.json"
    original_settings = b'{\n  "editor.fontSize": 14\n}\n'
    settings_path.write_bytes(original_settings)
    patcher = VsCodeCopilotPatcher()

    mcp_result = patcher.patch_mcp_json(
        mcp_path, "verity", {"command": "verity"}
    )
    assert mcp_result.changed is True
    assert mcp_result.backup_path is not None
    assert mcp_result.backup_path.read_bytes() == original_mcp
    settings_result = patcher.patch_settings_json(
        settings_path, {"chat.mcp.discovery.enabled": True}
    )
    assert settings_result.changed is True
    assert settings_result.backup_path is not None
    assert settings_result.backup_path.read_bytes() == original_settings

    patcher.restore(mcp_result.backup_path, mcp_path)
    patcher.restore(settings_result.backup_path, settings_path)

    assert mcp_path.read_bytes() == original_mcp
    assert settings_path.read_bytes() == original_settings


def test_vscode_workspace_report_detects_secret_in_servers(
    tmp_path: Path,
) -> None:
    server_config = {
        "command": "verity",
        "args": ["serve"],
        "env": {"API_KEY": "sk-live-1234567890abcdef"},
    }

    result = VsCodeCopilotPatcher().patch_workspace(
        tmp_path, server_config=server_config
    )

    assert result.report.scanned_file == str(
        tmp_path / ".vscode" / "mcp.json"
    )
    assert result.report.discovered_servers == ("verity",)
    assert result.report.is_safe is False
    assert any(
        finding.issue_id == "STATIC-SECRET-INLINE-001"
        for finding in result.report.findings
    )


def test_jsonc_patcher_inject_server_uses_mcp_servers(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        '{\n  // comment\n  "theme": "dark"\n}\n', encoding="utf-8"
    )
    server_config = {"command": "verity", "args": ["serve"]}

    changed = JsoncPatcher().inject_server(
        config_path, "verity", server_config
    )

    assert changed is True
    text = config_path.read_text(encoding="utf-8")
    data = _loads_jsonc(text)
    assert data["mcpServers"]["verity"] == server_config
    assert "servers" not in data
    assert "// comment" in text
