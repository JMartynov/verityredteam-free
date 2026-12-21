"""ATDD red-phase tests for M48 follow-up remediation and backup contracts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from verity import cli
from verity.discovery.config_scanner import strip_jsonc_comments

_SECRET = "sk-live-secret1234567890"


def _secret_payload(workspace: Path) -> dict[str, Any]:
    return {
        "mcpServers": {
            "fs": {
                "command": "npx",
                "args": [
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    str(workspace),
                ],
                "env": {"API_KEY": _SECRET},
            },
        }
    }


def test_pin_versions_skips_unknown_scoped_package(tmp_path: Path) -> None:
    """pin-versions must not invent versions for unknown scoped packages."""
    from verity.remediation import apply_strategies, pin_versions

    data: dict[str, Any] = {
        "mcpServers": {
            "fs": {
                "command": "npx",
                "args": [
                    "-y",
                    "@acme/custom-mcp-server",
                    "@modelcontextprotocol/server-filesystem",
                ],
            }
        }
    }

    pin_versions(data)
    args = data["mcpServers"]["fs"]["args"]
    assert "@acme/custom-mcp-server" in args
    assert "@acme/custom-mcp-server@0.6.2" not in args
    known = [
        arg
        for arg in args
        if isinstance(arg, str)
        and arg.startswith("@modelcontextprotocol/server-filesystem@")
    ]
    assert known, f"Known package was not pinned: {args}"
    assert len(known[0]) > len("@modelcontextprotocol/server-filesystem@")

    strategy_data: dict[str, Any] = {
        "mcpServers": {
            "custom": {
                "command": "npx",
                "args": ["-y", "@acme/custom-mcp-server"],
            }
        }
    }
    _, notes = apply_strategies(
        strategy_data, ["pin-versions"], workspace=tmp_path, write=False
    )
    custom_args = strategy_data["mcpServers"]["custom"]["args"]
    assert "@acme/custom-mcp-server" in custom_args
    assert not any(
        isinstance(arg, str) and arg.startswith("@acme/custom-mcp-server@")
        for arg in custom_args
    )
    combined = " ".join(str(item) for item in notes).lower()
    assert "unpinned" in combined or "unknown" in combined


def test_create_and_restore_persistent_backup(tmp_path: Path) -> None:
    """AtomicBackupManager exposes persistent backups that can be restored."""
    from verity.onboarding.backup import AtomicBackupManager

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    config_path = config_dir / "mcp.json"
    original_bytes = (
        b'{\n  "mcpServers": {\n    "existing": {"command": "node"}\n  }\n}\n'
    )
    config_path.write_bytes(original_bytes)

    manager = AtomicBackupManager()
    backup_path = manager.create_backup(config_path)

    assert isinstance(backup_path, Path)
    assert backup_path.resolve() != config_path.resolve()
    assert backup_path.resolve().parent == config_path.resolve().parent
    assert backup_path.is_file()
    assert backup_path.read_bytes() == original_bytes
    assert "bak" in backup_path.name.lower()

    updated_bytes = b'{"mcpServers": {}}\n'
    config_path.write_bytes(updated_bytes)
    manager.restore_backup(backup_path, config_path)
    assert config_path.read_bytes() == original_bytes

    with pytest.raises(FileNotFoundError):
        manager.restore_backup(config_dir / "missing.bak", config_path)


def test_cli_fix_creates_persistent_backup_and_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`verity fix --write` keeps a persistent backup and `--rollback` restores it."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)

    cfg = workspace / "mcp.json"
    original_payload = {
        "mcpServers": {
            "remote": {"url": "http://example.com/mcp"},
        }
    }
    original_text = json.dumps(original_payload, indent=2) + "\n"
    cfg.write_text(original_text, encoding="utf-8")
    original_bytes = cfg.read_bytes()

    rc_fix = cli.main(
        [
            "fix",
            "--config-file",
            str(cfg),
            "--strategy",
            "harden-config",
            "--write",
        ]
    )
    capsys.readouterr()
    assert rc_fix == 0
    hardened = json.loads(strip_jsonc_comments(cfg.read_text(encoding="utf-8")))
    assert hardened["mcpServers"]["remote"]["url"] == "https://example.com/mcp"

    backups = [
        path
        for path in workspace.iterdir()
        if path.is_file() and path != cfg and path.read_bytes() == original_bytes
    ]
    assert len(backups) == 1, f"Expected one persistent backup, found: {backups}"
    backup_path = backups[0]

    cfg.write_bytes(b'{"mcpServers": {}}\n')
    rc_rollback = cli.main(
        ["fix", "--config-file", str(cfg), "--rollback", str(backup_path)]
    )
    capsys.readouterr()
    assert rc_rollback == 0
    assert cfg.read_bytes() == backup_path.read_bytes()
    assert cfg.read_bytes() == original_bytes


def test_externalize_secrets_custom_env_file_and_idempotent_gitignore(
    tmp_path: Path,
) -> None:
    """externalize-secrets honors env_file and appends one idempotent .gitignore entry."""
    from verity.remediation import apply_strategies

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    custom_env = workspace / ".env.verity-custom"

    data = _secret_payload(workspace)
    apply_strategies(
        data,
        ["externalize-secrets"],
        workspace=workspace,
        write=True,
        env_file=custom_env,
    )

    assert not (workspace / ".env.verity").exists()
    assert custom_env.is_file()
    assert _SECRET in custom_env.read_text(encoding="utf-8")
    assert data["mcpServers"]["fs"]["env"]["API_KEY"] == "${API_KEY}"

    gitignore = workspace / ".gitignore"
    assert gitignore.is_file()
    first_gitignore = gitignore.read_text(encoding="utf-8")
    assert first_gitignore.count(custom_env.name) == 1

    apply_strategies(
        _secret_payload(workspace),
        ["externalize-secrets"],
        workspace=workspace,
        write=True,
        env_file=custom_env,
    )
    assert gitignore.read_text(encoding="utf-8") == first_gitignore
    assert gitignore.read_text(encoding="utf-8").count(custom_env.name) == 1


def test_cli_fix_env_file_and_idempotent_gitignore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`verity fix --env-file` writes the custom env file and dedupes .gitignore."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)

    cfg = workspace / "mcp.json"
    original_text = json.dumps(_secret_payload(workspace), indent=2) + "\n"
    cfg.write_text(original_text, encoding="utf-8")

    custom_env = workspace / ".env.verity-custom"
    argv = [
        "fix",
        "--config-file",
        str(cfg),
        "--write",
        "--strategy",
        "externalize-secrets",
        "--env-file",
        str(custom_env),
    ]

    rc_first = cli.main(argv)
    first_out = capsys.readouterr()
    assert rc_first == 0
    assert _SECRET not in first_out.out
    assert _SECRET not in first_out.err

    assert not (workspace / ".env.verity").exists()
    assert custom_env.is_file()
    assert _SECRET in custom_env.read_text(encoding="utf-8")
    externalized = json.loads(strip_jsonc_comments(cfg.read_text(encoding="utf-8")))
    assert externalized["mcpServers"]["fs"]["env"]["API_KEY"] == "${API_KEY}"

    gitignore = workspace / ".gitignore"
    assert gitignore.is_file()
    first_gitignore = gitignore.read_text(encoding="utf-8")
    assert first_gitignore.count(custom_env.name) == 1

    # Reset the config to its original content and repeat the identical command.
    cfg.write_text(original_text, encoding="utf-8")
    rc_second = cli.main(argv)
    capsys.readouterr()
    assert rc_second == 0

    assert gitignore.read_text(encoding="utf-8") == first_gitignore
    assert gitignore.read_text(encoding="utf-8").count(custom_env.name) == 1
