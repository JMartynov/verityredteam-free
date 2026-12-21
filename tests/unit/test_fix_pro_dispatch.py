"""Locked ATDD tests for TASK-84-PRO Pro dispatch and --verify."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from verity import cli


def _write_app(tmp_path: Path) -> Path:
    target = tmp_path / "app.py"
    target.write_text("def run(x: str) -> str:\n    return x\n", encoding="utf-8")
    return target


class _SpyProvider:
    """Callable stand-in for ``VerityToolDispatcher._remediation_cli_provider``."""

    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(options))
        return self.result


def _attach_provider(
    monkeypatch: pytest.MonkeyPatch, provider: Any
) -> None:
    from verity.mcp_server.tools import VerityToolDispatcher

    value: Any = staticmethod(provider) if provider is not None else None
    monkeypatch.setattr(
        VerityToolDispatcher,
        "_remediation_cli_provider",
        value,
        raising=False,
    )


def test_fix_parser_accepts_verify_flag() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(
        ["fix", "--path", "foo.py", "--strategy", "ast-sql", "--write", "--verify"]
    )
    assert args.verify is True
    assert args.path == "foo.py"
    assert args.strategy == ["ast-sql"]
    assert args.write is True


def test_fix_pro_strategy_returns_pro_feature_required_when_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = _write_app(tmp_path)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)
    spy = _SpyProvider({"ok": True})
    _attach_provider(monkeypatch, spy)

    rc = cli.main(
        [
            "fix",
            "--path",
            str(target),
            "--strategy",
            "ast-sql",
            "--write",
            "--verify",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "PRO_FEATURE_REQUIRED" in captured.out + captured.err
    assert spy.calls == []


def test_fix_pro_strategy_dispatches_to_remediation_cli_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = _write_app(tmp_path)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)
    result = {"ok": True, "exit_code": 0, "applied": ["ast-sql"]}
    spy = _SpyProvider(result)
    _attach_provider(monkeypatch, spy)

    rc = cli.main(
        [
            "fix",
            "--path",
            str(target),
            "--strategy",
            "ast-sql",
            "--write",
            "--verify",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert spy.calls == [
        {
            "path": str(target),
            "strategies": ["ast-sql"],
            "write": True,
            "verify": True,
            "dialect": None,
            "config_file": None,
            "output": None,
            "json": True,
        }
    ]
    parsed = json.loads(captured.out)
    assert parsed == result


def test_fix_pro_provider_propagates_nonzero_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = _write_app(tmp_path)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)
    spy = _SpyProvider(
        {"ok": False, "exit_code": 3, "error": "verification failed"}
    )
    _attach_provider(monkeypatch, spy)

    rc = cli.main(["fix", "--path", str(target), "--strategy", "ast-guard"])
    captured = capsys.readouterr()
    assert rc == 3
    assert "verification failed" in captured.out + captured.err


def test_fix_pro_unavailable_provider_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = _write_app(tmp_path)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)
    _attach_provider(monkeypatch, None)

    rc = cli.main(
        ["fix", "--path", str(target), "--strategy", "ast-sql", "--write"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "PRO_FEATURE_REQUIRED" in captured.out + captured.err


def test_fix_free_strategies_do_not_invoke_pro_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote": {
                        "url": "http://example.com/mcp",
                        "env": {"API_KEY": "sk-live-secret1234567890"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    spy = _SpyProvider({"ok": False, "exit_code": 3})
    _attach_provider(monkeypatch, spy)

    rc = cli.main(
        [
            "fix",
            "--config-file",
            str(cfg),
            "--strategy",
            "harden-config",
            "--strategy",
            "externalize-secrets",
        ]
    )
    capsys.readouterr()
    assert rc == 0
    assert spy.calls == []
