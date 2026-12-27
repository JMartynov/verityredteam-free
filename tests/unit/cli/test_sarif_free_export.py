"""ATDD tests for M56: Free OASIS SARIF v2.1.0 export (supersedes the M40 Pro gate)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import verity
from verity import cli


def _write_minimal_config(tmp_path: Path) -> Path:
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    return config_path


def _write_finding_config(tmp_path: Path) -> Path:
    config_path = tmp_path / "finding.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shell-srv": {
                        "command": "bash",
                        "args": ["-c", "npx -y pinned@1.0.0"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _force_free(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])


def test_free_sarif_export_without_pro_plugin(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """AC-56.1: Free --format sarif emits valid OASIS SARIF v2.1.0, never PRO_FEATURE_REQUIRED."""
    _force_free(monkeypatch)
    config_path = _write_minimal_config(tmp_path)

    rc = cli.main(
        ["scan", "--config-file", str(config_path), "--format", "sarif", "--offline"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    clean = json.loads(captured.out)
    assert clean["version"] == "2.1.0"
    assert "$schema" in clean
    assert clean["runs"][0]["tool"]["driver"]["version"] == verity.__version__
    assert clean["runs"][0]["results"] == []
    assert "PRO_FEATURE_REQUIRED" not in captured.out

    out_file = tmp_path / "results.sarif"
    rc_out = cli.main(
        [
            "scan",
            "--config-file",
            str(config_path),
            "--format",
            "sarif",
            "--output",
            str(out_file),
            "--offline",
        ]
    )
    captured_out = capsys.readouterr()
    assert rc_out == 0
    assert captured_out.err == ""
    assert out_file.stat().st_size > 0
    exported = json.loads(out_file.read_text(encoding="utf-8"))
    assert exported["version"] == "2.1.0"
    assert exported["runs"][0]["results"] == []

    finding_cfg = _write_finding_config(tmp_path)
    sarif_out = tmp_path / "findings.sarif"
    rc_findings = cli.main(
        [
            "scan",
            "--config-file",
            str(finding_cfg),
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--offline",
        ]
    )
    capsys.readouterr()
    assert rc_findings == 0
    payload = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert payload["runs"][0]["results"]

    rc_gate = cli.main(
        [
            "scan",
            "--config-file",
            str(finding_cfg),
            "--format",
            "sarif",
            "--fail-on-findings",
            "--offline",
        ]
    )
    gated = capsys.readouterr()
    assert rc_gate == 1
    assert "PRO_FEATURE_REQUIRED" not in gated.out
    assert json.loads(gated.out)["runs"][0]["results"]


def test_sarif_export_runs_free_without_pro_plugin(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """AC-56.1: superseded M40 gate — --format sarif succeeds without verity-pro."""
    _force_free(monkeypatch)
    config_path = _write_minimal_config(tmp_path)
    rc = cli.main(
        ["scan", "--config-file", str(config_path), "--format", "sarif", "--offline"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "PRO_FEATURE_REQUIRED" not in captured.out
    assert json.loads(captured.out)["version"] == "2.1.0"


def test_free_sarif_output_is_atomic(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Paired control: --output replaces an existing artifact atomically with no temp leftovers."""
    _force_free(monkeypatch)
    config_path = _write_minimal_config(tmp_path)
    existing_out = tmp_path / "existing.sarif"
    existing_out.write_text("STALE_CONTENT", encoding="utf-8")

    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(config_path),
            "--format",
            "sarif",
            "--output",
            str(existing_out),
            "--offline",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    payload = json.loads(existing_out.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert not list(tmp_path.glob(".existing.sarif-*.tmp"))


def test_load_sarif_exporter_falls_back_to_core_exporter(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Core stdlib SARIF exporter always resolves in Free (no verity-pro entry point)."""
    _force_free(monkeypatch)
    exporter = cli._load_sarif_exporter()
    assert callable(exporter)

    out_file = tmp_path / "fallback.sarif"
    assert cli._export_sarif({"findings": []}, str(out_file)) == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
