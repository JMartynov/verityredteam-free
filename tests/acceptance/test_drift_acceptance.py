"""ATDD acceptance tests for EPIC-2 continuous MCP config drift detection CLI."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

import verity.cli as cli_module

_OPENAI_VALUE = "sk-abcdefghijklmnopqrstuvwxyz1234567890"


def _write_config(sandbox_root: Path, servers: dict[str, Any]) -> Path:
    sandbox_root.mkdir(parents=True, exist_ok=True)
    path = sandbox_root / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    return path


def _base_servers() -> dict[str, Any]:
    return {"alpha": {"command": "npx", "args": ["-y", "alpha-pkg"]}}


def _run_cli(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    capsys.readouterr()
    exit_code = cli_module.main(args)
    captured = capsys.readouterr()
    return int(exit_code or 0), captured.out, captured.err


def test_cli_drift_snapshot_creates_0600_redacted_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(
        sandbox,
        {
            "leaky": {
                "command": "npx",
                "args": ["-y", "leaky-pkg"],
                "env": {"OPENAI_API_KEY": _OPENAI_VALUE},
            }
        },
    )
    baseline = tmp_path / "baseline.json"

    rc, out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )

    assert rc == 0
    assert baseline.is_file()
    assert stat.S_IMODE(baseline.stat().st_mode) == 0o600

    baseline_text = baseline.read_text(encoding="utf-8")
    assert _OPENAI_VALUE not in baseline_text
    assert _OPENAI_VALUE not in out

    payload = json.loads(out)
    assert isinstance(payload, dict)


def test_cli_drift_check_no_drift_returns_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    baseline = tmp_path / "baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0

    rc, out, _err = _run_cli(
        [
            "drift",
            "check",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0
    payload = json.loads(out)
    assert payload.get("status") == "NO_DRIFT"


def test_cli_drift_check_missing_baseline_returns_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    missing_baseline = tmp_path / "missing-baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "check",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(missing_baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 1


def test_cli_drift_check_detects_drift_returns_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    baseline = tmp_path / "baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0

    _write_config(
        sandbox,
        {
            "alpha": {
                "command": "npx",
                "args": ["-y", "alpha-pkg", "--allow-all"],
                "env": {"OPENAI_API_KEY": _OPENAI_VALUE},
            },
            "beta": {"command": "npx", "args": ["-y", "beta-pkg"]},
        },
    )

    rc, out, _err = _run_cli(
        [
            "drift",
            "check",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 2
    payload = json.loads(out)
    event_types = {
        str(event.get("event_type"))
        for event in payload.get("events", [])
    }
    assert "SERVER_ADDED" in event_types
    assert "ARG_MUTATED" in event_types
    assert "ENV_SECRET_EXPOSED" in event_types


def test_cli_drift_check_sarif_without_pro_returns_pro_feature_required(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    baseline = tmp_path / "baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0

    monkeypatch.setattr(cli_module, "_load_sarif_exporter", lambda: None)
    monkeypatch.setattr(cli_module, "_pro_plugin_available", lambda: False)

    rc, out, err = _run_cli(
        [
            "drift",
            "check",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "sarif",
        ],
        capsys,
    )

    assert "PRO_FEATURE_REQUIRED" in (out + err)
    assert rc in (0, 2)


def test_cli_drift_check_with_audit_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    baseline = tmp_path / "baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0

    rc, out, _err = _run_cli(
        [
            "drift",
            "check",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--audit",
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc in (0, 2)
    payload = json.loads(out)
    assert "audit_summary" in payload


def test_cli_drift_watch_max_cycles_jsonl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    _write_config(sandbox, _base_servers())
    baseline = tmp_path / "baseline.json"

    rc, _out, _err = _run_cli(
        [
            "drift",
            "snapshot",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc == 0

    rc, out, _err = _run_cli(
        [
            "drift",
            "watch",
            "--sandbox-root",
            str(sandbox),
            "--baseline",
            str(baseline),
            "--max-cycles",
            "2",
            "--interval",
            "0.05",
            "--format",
            "jsonl",
        ],
        capsys,
    )
    assert rc == 0
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines
    for line in lines:
        json.loads(line)
