"""Locked ATDD tests for Free autofix and explain Pro-plugin hooks (M50 / TASK-88-89-FREE)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from verity import cli
from verity.fingerprint.matcher import FingerprintMatcher
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.schemas import UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.tools import VerityToolDispatcher


def _make_context() -> ServerContext:
    """Build an empty in-memory ServerContext (no network or on-disk data needed)."""
    return ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())


def _get_remediation_actions() -> set[str]:
    """Return the declared action enum values for ``verity_remediation_ops``."""
    for tool in UNIFIED_TOOL_DEFINITIONS:
        if tool["name"] == "verity_remediation_ops":
            enum_values = tool["inputSchema"]["properties"]["action"]["enum"]
            return set(enum_values)
    raise AssertionError("verity_remediation_ops missing from UNIFIED_TOOL_DEFINITIONS")


class _MockAutofixProvider:
    """Minimal mock autofix provider supporting callable and method protocols."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(options)
        return {
            "ok": True,
            "action": "synthesize_verified_patch",
            "verified": True,
            "strategy_used": "MOCK_AUTOFIX",
            "unified_diff": "--- a/server.py\n+++ b/server.py\n",
        }

    def synthesize_verified_patch(self, options: dict[str, Any]) -> dict[str, Any]:
        return self(options)


class _MockExplainProvider:
    """Minimal mock explain provider supporting callable and method protocols."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(options)
        return {
            "ok": True,
            "action": "explain_finding_context",
            "non_normative": True,
            "developer_summary": "Mock triage rationale for finding context.",
        }

    def explain_finding_context(self, options: dict[str, Any]) -> dict[str, Any]:
        return self(options)


def test_autofix_hook_and_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-50.1: synthesize_verified_patch schema/gate fails closed without Pro and delegates when set."""
    monkeypatch.delitem(sys.modules, "verity_pro", raising=False)
    monkeypatch.delitem(sys.modules, "verity_lite", raising=False)

    assert "synthesize_verified_patch" in _get_remediation_actions()

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    assert callable(getattr(dispatcher, "set_autofix_provider", None))

    payload = {
        "action": "synthesize_verified_patch",
        "options": {
            "finding": {"rule_id": "VERITY-AST-SQL-001", "file_path": "server.py"},
            "dialect": "postgres",
        },
    }

    gated = dispatcher.execute_tool("verity_remediation_ops", payload)
    assert gated["ok"] is False
    assert gated["error"] == "PRO_FEATURE_REQUIRED"
    assert gated["verdict"] == "PRO_REQUIRED"

    # Paired benign control: free remediation action remains operational.
    benign = dispatcher.execute_tool(
        "verity_remediation_ops",
        {
            "action": "explain_vulnerability_remediation",
            "options": {"package_name": "safe-mcp-server"},
        },
    )
    assert benign["ok"] is True
    assert benign["action"] == "explain_vulnerability_remediation"

    # Delegated control: registered mock autofix provider handles synthesize_verified_patch.
    mock_provider = _MockAutofixProvider()
    dispatcher.set_autofix_provider(mock_provider)
    delegated = dispatcher.execute_tool("verity_remediation_ops", payload)
    assert delegated["ok"] is True
    assert delegated["verified"] is True
    assert delegated["strategy_used"] == "MOCK_AUTOFIX"
    assert len(mock_provider.calls) == 1


def test_explain_hook_and_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-50.2: explain_finding_context schema/gate fails closed without Pro and delegates when set."""
    monkeypatch.delitem(sys.modules, "verity_pro", raising=False)
    monkeypatch.delitem(sys.modules, "verity_lite", raising=False)

    assert "explain_finding_context" in _get_remediation_actions()

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    assert callable(getattr(dispatcher, "set_explain_provider", None))

    payload = {
        "action": "explain_finding_context",
        "options": {
            "finding": {"rule_id": "VERITY-AST-EXEC-001", "severity": "HIGH"},
            "snippet": "subprocess.run(cmd, shell=True)",
        },
    }

    gated = dispatcher.execute_tool("verity_remediation_ops", payload)
    assert gated["ok"] is False
    assert gated["error"] == "PRO_FEATURE_REQUIRED"
    assert gated["verdict"] == "PRO_REQUIRED"

    # Paired benign control: free remediation action remains operational on same instance.
    benign = dispatcher.execute_tool(
        "verity_remediation_ops",
        {
            "action": "explain_vulnerability_remediation",
            "options": {"package_name": "safe-mcp-server"},
        },
    )
    assert benign["ok"] is True
    assert benign["action"] == "explain_vulnerability_remediation"

    # Delegated control: registered mock explain provider handles explain_finding_context.
    mock_provider = _MockExplainProvider()
    dispatcher.set_explain_provider(mock_provider)
    delegated = dispatcher.execute_tool("verity_remediation_ops", payload)
    assert delegated["ok"] is True
    assert delegated["non_normative"] is True
    assert delegated["developer_summary"] == "Mock triage rationale for finding context."
    assert len(mock_provider.calls) == 1


def test_cli_autofix_and_explain_pro_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-50.3: `verity fix --autofix` and `verity scan . --explain` exit 2 with PRO_FEATURE_REQUIRED."""
    clean_dir = tmp_path / "clean_workspace"
    clean_dir.mkdir()
    monkeypatch.chdir(clean_dir)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])

    # 1. `verity fix --autofix` fails closed with exit code 2 and PRO_FEATURE_REQUIRED JSON.
    rc_fix = cli.main(["fix", "--autofix"])
    fix_out = capsys.readouterr()
    assert rc_fix == 2
    fix_payload = json.loads(fix_out.out)
    assert fix_payload["error"] == "PRO_FEATURE_REQUIRED"

    # 2. `verity scan . --explain` fails closed with exit code 2 and PRO_FEATURE_REQUIRED JSON.
    rc_scan_explain = cli.main(["scan", ".", "--explain"])
    explain_out = capsys.readouterr()
    assert rc_scan_explain == 2
    explain_payload = json.loads(explain_out.out)
    assert explain_payload["error"] == "PRO_FEATURE_REQUIRED"

    # 3. Paired benign control: standard `verity scan` on clean temp dir does not emit PRO_FEATURE_REQUIRED.
    rc_benign = cli.main(
        ["scan", "--path", str(clean_dir), "--offline", "--format", "json"]
    )
    benign_out = capsys.readouterr()
    assert rc_benign == 0
    assert "PRO_FEATURE_REQUIRED" not in benign_out.out
    assert "PRO_FEATURE_REQUIRED" not in benign_out.err
    benign_payload = json.loads(benign_out.out)
    assert benign_payload.get("error") != "PRO_FEATURE_REQUIRED"
