"""Locked ATDD tests for M48 / TASK-84-FREE interactive `verity init` and safe `verity fix`."""

from __future__ import annotations

import json
import os
import stat
import tomllib
from pathlib import Path

import pytest
import yaml

from verity import cli
from verity.discovery.config_scanner import strip_jsonc_comments
from verity.discovery.models import ClientType, DiscoveredServerConfig, LiveServerCapability
from verity.discovery.transports.stdio import StdioDiscoveryTransport


def test_jsonc_patcher_and_idempotency(tmp_path: Path) -> None:
    """AC-48.1: JsoncPatcher losslessly injects `verity serve` while preserving comments and URLs."""
    from verity.onboarding.jsonc_patcher import JsoncPatcher

    config_path = tmp_path / "mcp.jsonc"
    original_content = (
        "{\n"
        "  // Top-level line comment\n"
        "  /* Block comment\n"
        "     spanning multiple lines */\n"
        '  "mcpServers": {\n'
        "    // Existing remote server\n"
        '    "remote-docs": {\n'
        '      "url": "https://example.com/mcp // not a comment"\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    config_path.write_text(original_content, encoding="utf-8")

    patcher = JsoncPatcher()
    server_entry = {"command": "verity", "args": ["serve"]}

    changed_first = patcher.inject_server(
        config_path,
        server_name="verity",
        server_config=server_entry,
    )
    assert changed_first is True

    after_first = config_path.read_text(encoding="utf-8")
    assert "// Top-level line comment" in after_first
    assert "/* Block comment\n     spanning multiple lines */" in after_first
    assert "// Existing remote server" in after_first
    assert '"url": "https://example.com/mcp // not a comment"' in after_first
    assert after_first.count('"verity"') == 1

    parsed = json.loads(strip_jsonc_comments(after_first))
    assert parsed["mcpServers"]["remote-docs"]["url"] == "https://example.com/mcp // not a comment"
    assert parsed["mcpServers"]["verity"] == server_entry

    # Second call must be an idempotent no-op.
    changed_second = patcher.inject_server(
        config_path,
        server_name="verity",
        server_config=server_entry,
    )
    assert changed_second is False
    after_second = config_path.read_text(encoding="utf-8")
    assert after_second == after_first
    assert after_second.count('"verity"') == 1


def test_atomic_backup_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-48.2: Failed pre-flight StdioDiscoveryTransport handshake triggers byte-for-byte rollback."""
    from verity.onboarding.backup import AtomicBackupManager

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    config_path = config_dir / "mcp.json"
    original_bytes = b'{\n  "mcpServers": {\n    "existing": {"command": "node"}\n  }\n}\n'
    config_path.write_bytes(original_bytes)

    patched_content = (
        '{\n  "mcpServers": {\n    "existing": {"command": "node"},\n'
        '    "verity": {"command": "verity", "args": ["serve"]}\n  }\n}\n'
    )
    probe_cfg = DiscoveredServerConfig(
        client_type=ClientType.VSCODE,
        server_name="verity",
        command="verity",
        args=("serve",),
        config_path=str(config_path),
    )

    backup_seen_during_failed_inspect = False

    def _failing_inspect(
        self: StdioDiscoveryTransport, config: DiscoveredServerConfig
    ) -> LiveServerCapability:
        nonlocal backup_seen_during_failed_inspect
        backup_seen_during_failed_inspect = len(list(config_dir.iterdir())) >= 2
        return LiveServerCapability(
            server_name=config.server_name,
            is_responsive=False,
            error_message="timeout",
        )

    monkeypatch.setattr(StdioDiscoveryTransport, "inspect", _failing_inspect)

    manager = AtomicBackupManager()
    failed_cap = manager.apply_with_preflight(
        config_path,
        patched_content,
        server_config=probe_cfg,
    )
    assert backup_seen_during_failed_inspect is True
    assert failed_cap.is_responsive is False
    assert failed_cap.error_message == "timeout"
    assert config_path.read_bytes() == original_bytes
    assert [p.name for p in config_dir.iterdir()] == [config_path.name]

    backup_seen_during_healthy_inspect = False

    def _healthy_inspect(
        self: StdioDiscoveryTransport, config: DiscoveredServerConfig
    ) -> LiveServerCapability:
        nonlocal backup_seen_during_healthy_inspect
        backup_seen_during_healthy_inspect = len(list(config_dir.iterdir())) >= 2
        return LiveServerCapability(
            server_name=config.server_name,
            is_responsive=True,
        )

    monkeypatch.setattr(StdioDiscoveryTransport, "inspect", _healthy_inspect)

    healthy_cap = manager.apply_with_preflight(
        config_path,
        patched_content,
        server_config=probe_cfg,
    )
    assert backup_seen_during_healthy_inspect is True
    assert healthy_cap.is_responsive is True
    assert config_path.read_text(encoding="utf-8") == patched_content
    assert [p.name for p in config_dir.iterdir()] == [config_path.name]


def test_init_scaffolding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-48.3: `verity init --all-clients --workspace --non-interactive -y --register-mcp --auto-approve` scaffolds idempotently."""
    workspace = tmp_path / "workspace"
    home = tmp_path / "home"
    workspace.mkdir()
    home.mkdir()

    monkeypatch.chdir(workspace)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(
        StdioDiscoveryTransport,
        "inspect",
        lambda self, config: LiveServerCapability(
            server_name=config.server_name,
            is_responsive=True,
        ),
    )

    argv = [
        "init",
        "--all-clients",
        "--workspace",
        "--non-interactive",
        "-y",
        "--register-mcp",
        "--auto-approve",
    ]
    rc1 = cli.main(argv)
    capsys.readouterr()
    assert rc1 == 0

    verity_toml = workspace / "verity.toml"
    verity_ignore = workspace / ".verityignore"
    policies_yaml = workspace / ".agents" / "policies.yaml"
    vscode_settings = workspace / ".vscode" / "settings.json"

    for expected_file in (verity_toml, verity_ignore, policies_yaml, vscode_settings):
        assert expected_file.is_file(), f"Missing scaffolded file: {expected_file}"

    tomllib.loads(verity_toml.read_text(encoding="utf-8"))
    yaml.safe_load(policies_yaml.read_text(encoding="utf-8"))
    json.loads(strip_jsonc_comments(vscode_settings.read_text(encoding="utf-8")))

    first_snapshots = {
        path: path.read_text(encoding="utf-8")
        for path in (verity_toml, verity_ignore, policies_yaml, vscode_settings)
    }

    # Re-running must be idempotent and not create duplicate keys.
    rc2 = cli.main(argv)
    capsys.readouterr()
    assert rc2 == 0

    for path, first_text in first_snapshots.items():
        second_text = path.read_text(encoding="utf-8")
        assert second_text == first_text, f"Duplicate or non-idempotent write in {path}"


def test_fix_dry_run_strategies_and_pro_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-48.4: `verity fix` defaults to dry-run with masked secrets, supports Free strategies with `--write`, and gates Pro AST/PR strategies."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)

    secret = "sk-live-secret1234567890"
    cfg = workspace / "mcp.json"
    original_payload = {
        "mcpServers": {
            "fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", str(workspace)],
                "env": {
                    "API_KEY": secret,
                },
            },
            "remote": {
                "url": "http://example.com/mcp",
            },
        }
    }
    original_text = json.dumps(original_payload, indent=2) + "\n"
    cfg.write_text(original_text, encoding="utf-8")

    # 1. Default dry-run: exit 0, disk untouched, secret masked in stdout/stderr.
    rc_dry = cli.main(["fix", "--config-file", str(cfg)])
    dry_out = capsys.readouterr()
    assert rc_dry == 0
    assert cfg.read_text(encoding="utf-8") == original_text
    assert secret not in dry_out.out
    assert secret not in dry_out.err

    # 2. Free strategy: pin-versions
    rc_pin = cli.main(
        ["fix", "--config-file", str(cfg), "--write", "--strategy", "pin-versions"]
    )
    capsys.readouterr()
    assert rc_pin == 0
    pinned_data = json.loads(strip_jsonc_comments(cfg.read_text(encoding="utf-8")))
    fs_args = pinned_data["mcpServers"]["fs"]["args"]
    assert any(
        isinstance(arg, str)
        and arg.startswith("@modelcontextprotocol/server-filesystem@")
        and len(arg) > len("@modelcontextprotocol/server-filesystem@")
        for arg in fs_args
    )

    # 3. Free strategy: externalize-secrets -> writes .env.verity with 0o600 permissions
    rc_sec = cli.main(
        ["fix", "--config-file", str(cfg), "--write", "--strategy", "externalize-secrets"]
    )
    sec_out = capsys.readouterr()
    assert rc_sec == 0
    assert secret not in sec_out.out
    assert secret not in sec_out.err

    sec_data = json.loads(strip_jsonc_comments(cfg.read_text(encoding="utf-8")))
    api_key_val = sec_data["mcpServers"]["fs"]["env"]["API_KEY"]
    assert api_key_val != secret
    assert "${" in api_key_val

    env_verity = workspace / ".env.verity"
    assert env_verity.is_file()
    assert secret in env_verity.read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(env_verity.stat().st_mode) == 0o600

    # 4. Free strategy: harden-config
    rc_harden = cli.main(
        ["fix", "--config-file", str(cfg), "--write", "--strategy", "harden-config"]
    )
    capsys.readouterr()
    assert rc_harden == 0
    hardened_data = json.loads(strip_jsonc_comments(cfg.read_text(encoding="utf-8")))
    assert hardened_data["mcpServers"]["remote"]["url"] == "https://example.com/mcp"

    # 5. Pro gate: ast-sql, ast-guard, remediate-pr, and --path src/app.py
    src_app = workspace / "src" / "app.py"
    src_app.parent.mkdir(parents=True, exist_ok=True)
    src_app.write_text("def run(x: str) -> str:\n    return x\n", encoding="utf-8")

    for gated_args in (
        ["fix", "--config-file", str(cfg), "--strategy", "ast-sql"],
        ["fix", "--config-file", str(cfg), "--strategy", "ast-guard"],
        ["fix", "--config-file", str(cfg), "--strategy", "remediate-pr"],
        ["fix", "--path", "src/app.py"],
    ):
        rc_gated = cli.main(gated_args)
        gated_out = capsys.readouterr()
        combined = gated_out.out + gated_out.err
        assert rc_gated == 2, f"Expected exit 2 for {gated_args}, got {rc_gated}"
        assert "PRO_FEATURE_REQUIRED" in combined
