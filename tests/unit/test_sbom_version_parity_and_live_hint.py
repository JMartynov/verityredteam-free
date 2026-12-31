"""Locked ATDD tests for exporter version parity and live-probe skipped hint."""

from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path

import pytest

import verity
from verity import cli
from verity.discovery import auditor as auditor_module
from verity.discovery.models import FindingSeverity, ServerAuditRecord
from verity.reporting.sbom import render_scan_cyclonedx, render_scan_spdx

REMOTE_SERVERS = {
    "remote-http": {"url": "http://example.com/mcp"},
    "remote-https": {"url": "https://example.com/mcp"},
    "remote-sse": {"url": "https://example.com/sse"},
    "remote-ws": {"url": "ws://example.com/ws"},
}


def _write_config(tmp_path: Path, servers: dict) -> Path:
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def _write_workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / ".mcp.json").write_text(
        json.dumps({"mcpServers": REMOTE_SERVERS}), encoding="utf-8"
    )
    return workspace


def _fake_record(config, findings=()):
    return ServerAuditRecord(
        server_name=config.server_name,
        client_type=config.client_type,
        config_path=config.config_path,
        findings=tuple(findings),
        highest_severity=(
            findings[0].severity if findings else FindingSeverity.INFO
        ),
    )


def _skipped_names(skipped: dict) -> set[str]:
    names: set[str] = set()
    for entry in skipped.get("servers", []):
        if isinstance(entry, dict):
            name = entry.get("server_name") or entry.get("name")
            if name:
                names.add(str(name))
        else:
            names.add(str(entry))
    return names


@pytest.fixture
def patch_auditor(monkeypatch):
    def install(audit_impl=None):
        calls: list[tuple[str, bool]] = []

        def fake_init(self, *args, **kwargs):
            pass

        def wrapper(self, config, live_probe=False):
            calls.append((config.server_name, live_probe))
            if audit_impl is not None:
                return audit_impl(config, live_probe)
            return _fake_record(config, ())

        monkeypatch.setattr(
            auditor_module.ConsolidatedSecurityAuditor, "__init__", fake_init
        )
        monkeypatch.setattr(
            auditor_module.ConsolidatedSecurityAuditor,
            "audit_server",
            wrapper,
        )
        return calls

    return install


@pytest.mark.parametrize("fmt", ["sarif", "cyclonedx", "spdx"])
def test_exporter_version_parity(tmp_path, capsys, patch_auditor, fmt):
    patch_auditor()
    cfg = _write_config(
        tmp_path,
        {"srv": {"command": "npx", "args": ["-y", "safe-server@1.0.0"]}},
    )
    rc = cli.main(
        ["scan", "--config-file", str(cfg), "--offline", "--format", fmt]
    )
    out = capsys.readouterr().out
    assert rc == 0
    if verity.__version__ != "0.2.1":
        assert "0.2.1" not in out
    doc = json.loads(out)
    if fmt == "sarif":
        driver = doc["runs"][0]["tool"]["driver"]
        assert (
            driver.get("semanticVersion") == verity.__version__
            or driver.get("version") == verity.__version__
        )
    elif fmt == "cyclonedx":
        assert doc["metadata"]["tools"][0]["version"] == verity.__version__
    else:
        creators = doc["creationInfo"]["creators"]
        assert f"Tool: Verity-{verity.__version__}" in creators


def test_sbom_prefers_importlib_metadata_over_shadowed_version(monkeypatch):
    monkeypatch.setattr(verity, "__version__", "0.2.25")
    monkeypatch.setattr(
        importlib.metadata,
        "version",
        lambda pkg: "9.8.7" if pkg == "verity-redteam-core" else "0.0.0",
    )
    cdx = render_scan_cyclonedx([])
    spdx = render_scan_spdx([])
    assert cdx["metadata"]["tools"][0]["version"] == "9.8.7"
    assert "Tool: Verity-9.8.7" in spdx["creationInfo"]["creators"]


def test_sbom_falls_back_to_verity_version_when_package_not_found(monkeypatch):
    monkeypatch.setattr(verity, "__version__", "0.2.25")

    def raise_not_found(pkg: str) -> str:
        raise importlib.metadata.PackageNotFoundError(pkg)

    monkeypatch.setattr(importlib.metadata, "version", raise_not_found)
    cdx = render_scan_cyclonedx([])
    spdx = render_scan_spdx([])
    assert cdx["metadata"]["tools"][0]["version"] == "0.2.25"
    assert "Tool: Verity-0.2.25" in spdx["creationInfo"]["creators"]


def test_live_probe_skipped_config_file_json(tmp_path, capsys, patch_auditor):
    patch_auditor()
    cfg = _write_config(tmp_path, REMOTE_SERVERS)
    rc = cli.main(
        ["scan", "--config-file", str(cfg), "--offline", "--format", "json"]
    )
    out = capsys.readouterr().out
    assert rc == 0
    report = json.loads(out)
    skipped = report["summary"]["live_probe_skipped"]
    assert isinstance(skipped, dict)
    assert skipped["count"] >= 1
    assert set(REMOTE_SERVERS) <= _skipped_names(skipped)
    assert not any(
        "UNSCANNED_REMOTE" in str(f.get("rule_id", ""))
        for f in report["findings"]
    )


def test_live_probe_skipped_path_workspace(tmp_path, capsys, patch_auditor):
    patch_auditor()
    workspace = _write_workspace(tmp_path)
    rc = cli.main(
        ["scan", "--path", str(workspace), "--offline", "--format", "json"]
    )
    out = capsys.readouterr().out
    assert rc == 0
    report = json.loads(out)
    skipped = report["summary"]["live_probe_skipped"]
    assert skipped["count"] >= 1
    assert set(REMOTE_SERVERS) <= _skipped_names(skipped)


def test_live_probe_skipped_workstation(
    tmp_path, capsys, patch_auditor, monkeypatch
):
    patch_auditor()
    home = tmp_path / "home"
    cursor = home / ".cursor" / "mcp.json"
    cursor.parent.mkdir(parents=True)
    cursor.write_text(
        json.dumps({"mcpServers": REMOTE_SERVERS}), encoding="utf-8"
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setenv("VERITY_CACHE_DIR", str(tmp_path / "cache"))
    rc = cli.main(["scan", "--offline", "--format", "json"])
    out = capsys.readouterr().out
    assert rc == 0
    report = json.loads(out)
    skipped = report["summary"]["live_probe_skipped"]
    assert skipped["count"] >= 1
    assert set(REMOTE_SERVERS) <= _skipped_names(skipped)


def test_fail_on_findings_clean_remote_config(
    tmp_path, capsys, patch_auditor
):
    patch_auditor()
    cfg = _write_config(tmp_path, REMOTE_SERVERS)
    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(cfg),
            "--offline",
            "--format",
            "json",
            "--fail-on-findings",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    report = json.loads(out)
    assert not report["findings"]


def test_live_probe_hint_terminal_output(tmp_path, capsys, patch_auditor):
    patch_auditor()
    cfg = _write_config(tmp_path, REMOTE_SERVERS)
    rc = cli.main(
        ["scan", "--config-file", str(cfg), "--offline", "--format", "terminal"]
    )
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert rc == 0
    assert "--live-probe" in text
    assert any(name in text for name in REMOTE_SERVERS)


def test_live_probe_enabled_summary_json(tmp_path, capsys, patch_auditor):
    patch_auditor()
    cfg = _write_config(tmp_path, REMOTE_SERVERS)
    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(cfg),
            "--offline",
            "--live-probe",
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    report = json.loads(out)
    skipped = report["summary"].get("live_probe_skipped", {})
    assert skipped.get("count", 0) == 0


def test_live_probe_enabled_no_hint_terminal(
    tmp_path, capsys, patch_auditor
):
    patch_auditor()
    cfg = _write_config(tmp_path, REMOTE_SERVERS)
    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(cfg),
            "--offline",
            "--live-probe",
            "--format",
            "terminal",
        ]
    )
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert rc == 0
    assert "--live-probe" not in text
