"""Unit tests for M56/M59/M60/M61 review fixes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from verity import cli
from verity.mcp_server.handlers.remediation import RemediationHandlerMixin


class _StubContext:
    vuln_engine = None


class _StubHandler(RemediationHandlerMixin):
    def __init__(self) -> None:
        self.context = _StubContext()


def test_remediate_preview_rejects_relative_traversal(tmp_path: Path) -> None:
    handler = _StubHandler()
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    result = handler._execute_remediate_preview(
        {"repo_root": str(repo_root), "path": "../../etc/passwd"}
    )
    assert result.get("ok") is False
    assert result.get("error")


def test_remediate_preview_rejects_absolute_outside(tmp_path: Path) -> None:
    handler = _StubHandler()
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    result = handler._execute_remediate_preview(
        {"repo_root": str(repo_root), "path": str(outside)}
    )
    assert result.get("ok") is False
    assert result.get("error")


def test_normalize_jsonc_preserves_string_literals() -> None:
    from verity.onboarding.jsonc_patcher import _normalize_jsonc

    text = (
        '{"a": "hello, } world", "b": "arr, ] ok", '
        '"c": [1, 2,],}'
    )
    parsed = json.loads(_normalize_jsonc(text))
    assert parsed["a"] == "hello, } world"
    assert parsed["b"] == "arr, ] ok"
    assert parsed["c"] == [1, 2]


def test_rollback_rejects_manifest_path_traversal(tmp_path: Path) -> None:
    from verity.onboarding.backup import AtomicBackupManager

    workspace = tmp_path / "ws"
    workspace.mkdir()
    backup_dir = workspace / ".verity" / "backups" / "20240101T000000Z"
    backup_dir.mkdir(parents=True)
    (tmp_path / "outside.json").write_text(
        '{"evil": true}', encoding="utf-8"
    )
    manifest = {
        "version": 1,
        "files": [
            {
                "path": str(workspace / "target.json"),
                "existed": True,
                "backup": "../outside.json",
            }
        ],
    }
    (backup_dir / "manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        AtomicBackupManager().rollback_latest(workspace)


def test_emit_creates_missing_parent_dirs(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "deep" / "report.json"
    cli._emit("hello\n", str(target))
    assert target.read_text(encoding="utf-8") == "hello\n"


def _make_auditor() -> Any:
    from verity.discovery.auditor import ConsolidatedSecurityAuditor

    auditor = ConsolidatedSecurityAuditor.__new__(ConsolidatedSecurityAuditor)
    matcher = MagicMock()
    matcher.match_static_config.return_value = MagicMock(matched=False)
    matcher.match_live_capability.return_value = MagicMock(matched=False)
    auditor.matcher = matcher
    auditor.vuln_engine = None
    auditor.transport = MagicMock(timeout_seconds=5.0)
    auditor.enable_reputation = False
    auditor.reputation_scorer = None
    auditor.min_reputation_score = None
    return auditor


def _audit_args(args: tuple[str, ...]) -> Any:
    from verity.discovery.models import (
        ClientType,
        DiscoveredServerConfig,
        TransportType,
    )

    return DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="wild",
        command="node",
        args=args,
        env={},
        headers={},
        transport_type=TransportType.STDIO,
    )


@pytest.mark.parametrize(
    "args",
    [
        ("server.js", "--root=/"),
        ("server.js", "--path=~/"),
        ("server.js", "--root=~"),
    ],
)
def test_mount_tokens_detects_eq_joined_wildcards(
    args: tuple[str, ...],
) -> None:
    auditor = _make_auditor()
    record = auditor.audit_server(_audit_args(args), live_probe=False)
    rule_ids = {f.issue_id for f in record.findings}
    assert "SEC-STATIC-WILDCARD-MOUNT" in rule_ids


def test_serve_parser_host_default_and_auth_token() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["serve", "--transport", "http"])
    assert args.host == "127.0.0.1"
    assert args.auth_token is None

    args2 = parser.parse_args(
        ["serve", "--transport", "http", "--auth-token", "abc"]
    )
    assert args2.auth_token == "abc"


def test_scan_global_preserves_home_config_client_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verity.discovery.config_scanner import MultiClientConfigScanner
    from verity.discovery.models import ClientType

    fake_home = tmp_path / "home"
    claude_dir = fake_home / "Library" / "Application Support" / "Claude"
    claude_dir.mkdir(parents=True)
    claude_cfg = claude_dir / "claude_desktop_config.json"
    claude_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "home-server": {
                        "command": "node",
                        "args": ["server.js"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    explicit_cfg = tmp_path / "explicit.json"
    explicit_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "explicit-server": {
                        "command": "node",
                        "args": ["other.js"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(
        MultiClientConfigScanner,
        "get_standard_client_paths",
        classmethod(
            lambda cls, base_home=None: {
                ClientType.CLAUDE_DESKTOP: [claude_cfg],
            }
        ),
    )
    monkeypatch.setattr(
        MultiClientConfigScanner,
        "scan_global_npm",
        classmethod(lambda cls: []),
    )

    entries = MultiClientConfigScanner.discover_home_config_entries()
    assert entries == [(claude_cfg.resolve(), ClientType.CLAUDE_DESKTOP)]
    assert MultiClientConfigScanner.discover_home_config_paths() == [
        claude_cfg.resolve()
    ]

    _findings, scanned_files, configs = cli._collect_config_findings(
        config_file=[str(explicit_cfg)],
        scan_workstation=False,
        scan_global=True,
    )
    assert str(claude_cfg.resolve()) in scanned_files
    by_name = {cfg.server_name: cfg for cfg in configs}
    assert by_name["home-server"].client_type == ClientType.CLAUDE_DESKTOP
    assert by_name["explicit-server"].client_type == ClientType.CUSTOM
