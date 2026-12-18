"""Locked ATDD tests for TASK-88 / AC-88.1 autofix hook (verityredteam-free)."""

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


def _get_tool_definition(name: str) -> dict[str, Any]:
    """Return the declared tool definition for ``name``."""
    for tool in UNIFIED_TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    raise AssertionError(f"{name} missing from UNIFIED_TOOL_DEFINITIONS")


class _MockAutofixProvider:
    """Minimal mock autofix provider supporting callable and method protocols."""

    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(options)
        return dict(self.response)

    def synthesize_verified_patch(self, options: dict[str, Any]) -> dict[str, Any]:
        return self(options)


def _install_wiring_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
    provider: Any,
) -> None:
    """Wrap VerityToolDispatcher so every created instance registers the provider."""

    class _WiringDispatcher(VerityToolDispatcher):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.set_autofix_provider(provider)

    import verity.mcp_server.tools as tools_module

    monkeypatch.setattr(tools_module, "VerityToolDispatcher", _WiringDispatcher)
    if hasattr(cli, "VerityToolDispatcher"):
        monkeypatch.setattr(cli, "VerityToolDispatcher", _WiringDispatcher)


def test_synthesize_verified_patch_and_cli_autofix_pro_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-88.1: autofix schema/gate fails closed without Pro; benign actions stay free."""
    monkeypatch.delitem(sys.modules, "verity_pro", raising=False)
    monkeypatch.delitem(sys.modules, "verity_lite", raising=False)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])
    monkeypatch.chdir(tmp_path)

    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    assert callable(getattr(dispatcher, "set_autofix_provider", None))

    tool = _get_tool_definition("verity_remediation_ops")
    properties = tool["inputSchema"]["properties"]
    assert "synthesize_verified_patch" in properties["action"]["enum"]
    option_properties = properties["options"]["properties"]
    expected_options = [
        "finding",
        "source_files",
        "dialect",
        "target_url",
        "condition_id",
        "exploit_call",
        "baseline_call",
        "max_attempts",
        "provider",
        "model",
    ]
    for option in expected_options:
        assert option in option_properties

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

    rc_fix = cli.main(["fix", "--autofix"])
    fix_out = capsys.readouterr()
    assert rc_fix == 2
    fix_payload = json.loads(fix_out.out)
    assert fix_payload["error"] == "PRO_FEATURE_REQUIRED"

    dispatcher.set_remediation_pro_enabled(True)
    benign_query = dispatcher.execute_tool(
        "verity_remediation_ops",
        {
            "action": "generate_safe_parameterized_query",
            "options": {"sql_query": "SELECT * FROM users WHERE id = 1"},
        },
    )
    assert benign_query["ok"] is True
    assert benign_query.get("error") != "PRO_FEATURE_REQUIRED"


def test_cli_fix_autofix_wires_to_pro_provider_and_write_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-88.1: `verity fix --autofix` wires provider options and honors --write."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    server_py = workspace / "server.py"
    original = 'def run_query(q):\n    return f"SELECT * FROM users WHERE id = {q}"\n'
    server_py.write_text(original, encoding="utf-8")
    patched = (
        "def run_query(q):\n"
        "    return 'SELECT * FROM users WHERE id = ?'\n"
    )

    finding_json = workspace / "finding.json"
    finding = {
        "rule_id": "VERITY-AST-SQL-001",
        "file_path": str(server_py),
        "severity": "HIGH",
    }
    finding_json.write_text(json.dumps(finding), encoding="utf-8")

    monkeypatch.chdir(workspace)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])

    base_args = [
        "fix",
        "--autofix",
        "--finding-file",
        str(finding_json),
        "--path",
        str(server_py),
        "--dialect",
        "postgres",
        "--target-url",
        "http://localhost:8000/mcp",
        "--condition-id",
        "cond-1",
        "--llm-provider",
        "deepseek",
        "--llm-model",
        "deepseek-flash",
        "--max-attempts",
        "3",
        "--json",
    ]

    verified_response = {
        "ok": True,
        "action": "synthesize_verified_patch",
        "verified": True,
        "strategy_used": "MOCK_AUTOFIX",
        "unified_diff": "--- a/server.py\n+++ b/server.py\n",
        "patched_files": {str(server_py): patched},
    }

    # Case A: verified without --write leaves the file untouched.
    provider_a = _MockAutofixProvider(verified_response)
    _install_wiring_dispatcher(monkeypatch, provider_a)
    rc_a = cli.main(list(base_args))
    out_a = capsys.readouterr()
    assert rc_a == 0
    payload_a = json.loads(out_a.out)
    assert payload_a["verified"] is True
    assert len(provider_a.calls) == 1
    options_a = provider_a.calls[0]
    assert options_a["dialect"] == "postgres"
    assert options_a["target_url"] == "http://localhost:8000/mcp"
    assert options_a["condition_id"] == "cond-1"
    assert options_a["provider"] == "deepseek"
    assert options_a["model"] == "deepseek-flash"
    assert options_a["max_attempts"] == 3
    assert "finding" in options_a
    assert "source_files" in options_a
    assert server_py.read_text(encoding="utf-8") == original

    # Case B: verified with --write updates the file.
    provider_b = _MockAutofixProvider(verified_response)
    _install_wiring_dispatcher(monkeypatch, provider_b)
    rc_b = cli.main([*base_args, "--write"])
    out_b = capsys.readouterr()
    assert rc_b == 0
    json.loads(out_b.out)
    assert server_py.read_text(encoding="utf-8") == patched

    # Case C: unverified with --write fails and does not touch the file.
    server_py.write_text(original, encoding="utf-8")
    unverified_response = {
        "ok": False,
        "action": "synthesize_verified_patch",
        "verified": False,
        "error": "VERIFICATION_FAILED",
        "patched_files": {str(server_py): "UNVERIFIED_CORRUPT_CONTENT"},
    }
    provider_c = _MockAutofixProvider(unverified_response)
    _install_wiring_dispatcher(monkeypatch, provider_c)
    rc_c = cli.main([*base_args, "--write"])
    capsys.readouterr()
    assert rc_c != 0
    assert server_py.read_text(encoding="utf-8") == original


def test_cli_autofix_write_applies_edits_and_rejects_traversal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-88.1: --write applies edits and rejects ../ path traversal."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    server_py = workspace / "server.py"
    server_py.write_text("value = 'UNSAFE'\n", encoding="utf-8")

    monkeypatch.chdir(workspace)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])

    verified_response = {
        "ok": True,
        "action": "synthesize_verified_patch",
        "verified": True,
        "strategy_used": "MOCK_AUTOFIX",
        "edits": [
            {
                "file_path": "server.py",
                "target": "UNSAFE",
                "replacement": "SAFE",
            }
        ],
    }

    provider = _MockAutofixProvider(verified_response)
    _install_wiring_dispatcher(monkeypatch, provider)
    rc = cli.main(
        [
            "fix",
            "--autofix",
            "--path",
            str(server_py),
            "--write",
            "--json",
        ]
    )
    capsys.readouterr()
    assert rc == 0
    assert server_py.read_text(encoding="utf-8") == "value = 'SAFE'\n"

    outside = tmp_path / "outside.txt"
    outside.write_text("UNSAFE\n", encoding="utf-8")
    traversal_response = {
        "ok": True,
        "action": "synthesize_verified_patch",
        "verified": True,
        "strategy_used": "MOCK_AUTOFIX",
        "edits": [
            {
                "file_path": "../outside.txt",
                "target": "UNSAFE",
                "replacement": "PWNED",
            }
        ],
    }
    provider2 = _MockAutofixProvider(traversal_response)
    _install_wiring_dispatcher(monkeypatch, provider2)
    rc_traversal = cli.main(
        [
            "fix",
            "--autofix",
            "--path",
            str(server_py),
            "--write",
            "--json",
        ]
    )
    capsys.readouterr()
    assert rc_traversal != 0
    assert outside.read_text(encoding="utf-8") == "UNSAFE\n"
