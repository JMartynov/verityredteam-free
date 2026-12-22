"""ATDD red-phase tests for TASK-124-PRO Free remediation hooks."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from verity.cli import main
from verity.mcp_server.schemas import UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.tools import VerityToolDispatcher


def _make_dispatcher() -> VerityToolDispatcher:
    return VerityToolDispatcher(MagicMock(), load_plugins=False)


def _noop_log(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        VerityToolDispatcher,
        "_log_tool_event",
        staticmethod(lambda *args, **kwargs: None),
    )


def _find_remediate_apply_definition() -> dict[str, Any] | None:
    for entry in UNIFIED_TOOL_DEFINITIONS:
        if entry.get("name") == "verity_remediate_apply":
            return entry
    return None


def _patch_dispatcher_provider(monkeypatch: pytest.MonkeyPatch, provider: Any) -> None:
    original_init = VerityToolDispatcher.__init__

    def patched_init(self: VerityToolDispatcher, *args: Any, **kwargs: Any) -> None:
        original_init(self, *args, **kwargs)
        self.set_remediation_cli_provider(provider)

    monkeypatch.setattr(VerityToolDispatcher, "__init__", patched_init)


_PAYLOAD: dict[str, Any] = {
    "repo_root": ".",
    "patch": "--- a/x.py\n+++ b/x.py\n",
    "patch_sha256": "0" * 64,
    "user_confirmed": True,
}


def test_remediation_cli_provider_defaults_to_none() -> None:
    dispatcher = _make_dispatcher()
    assert dispatcher._remediation_cli_provider is None


def test_set_remediation_cli_provider_sets_attribute() -> None:
    dispatcher = _make_dispatcher()
    provider = MagicMock()
    dispatcher.set_remediation_cli_provider(provider)
    assert dispatcher._remediation_cli_provider is provider


def test_remediate_apply_provider_defaults_to_none() -> None:
    dispatcher = _make_dispatcher()
    assert dispatcher._remediate_apply_provider is None


def test_set_remediate_apply_provider_sets_attribute() -> None:
    dispatcher = _make_dispatcher()
    provider = MagicMock()
    dispatcher.set_remediate_apply_provider(provider)
    assert dispatcher._remediate_apply_provider is provider


def test_schema_remediate_apply_annotations() -> None:
    entry = _find_remediate_apply_definition()
    assert entry is not None
    annotations = entry.get("annotations", {})
    assert annotations.get("readOnlyHint") is False
    assert annotations.get("destructiveHint") is True


def test_schema_remediate_apply_input_schema() -> None:
    entry = _find_remediate_apply_definition()
    assert entry is not None
    schema = entry.get("inputSchema") or entry.get("parameters")
    assert schema is not None
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    for key in ("repo_root", "patch", "patch_sha256", "user_confirmed"):
        assert key in properties
        assert key in required


def test_remediate_apply_fails_closed_without_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _noop_log(monkeypatch)
    dispatcher = _make_dispatcher()
    result = dispatcher.execute_tool("verity_remediate_apply", dict(_PAYLOAD))
    assert result["ok"] is False
    assert result["error"] == "PRO_FEATURE_REQUIRED"


def test_remediate_apply_delegates_to_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _noop_log(monkeypatch)
    dispatcher = _make_dispatcher()
    sentinel: dict[str, Any] = {"ok": True, "applied": True}
    calls: list[dict[str, Any]] = []

    def provider(args: dict[str, Any]) -> dict[str, Any]:
        calls.append(args)
        return sentinel

    dispatcher.set_remediate_apply_provider(provider)
    result = dispatcher.execute_tool(
        "verity_remediate_apply", dict(_PAYLOAD)
    )
    assert calls == [_PAYLOAD]
    assert result == sentinel


def test_fix_code_dry_run_and_apply_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["fix", "--code", "--dry-run", "--apply"])
    assert exc_info.value.code != 0


def test_fix_code_requires_pro_plugin(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("verity.cli._pro_plugin_available", lambda: False)
    return_code = main(["fix", "--code"])
    captured = capsys.readouterr()
    assert return_code == 2
    assert "PRO_FEATURE_REQUIRED" in (captured.out + captured.err)


def test_fix_code_dry_run_default_options(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setattr("verity.cli._pro_plugin_available", lambda: True)
    captured: list[dict[str, Any]] = []

    def provider(options: dict[str, Any]) -> dict[str, Any]:
        captured.append(options)
        return {"ok": True, "exit_code": 0, "summary": "ok"}

    _patch_dispatcher_provider(monkeypatch, provider)
    return_code = main(["fix", "--code", "--path", str(tmp_path)])
    assert return_code == 0
    assert captured
    options = captured[-1]
    assert options.get("code") is True
    assert options.get("dry_run") is True
    assert options.get("apply") is False


def test_fix_code_apply_options(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setattr("verity.cli._pro_plugin_available", lambda: True)
    captured: list[dict[str, Any]] = []

    def provider(options: dict[str, Any]) -> dict[str, Any]:
        captured.append(options)
        return {"ok": True, "exit_code": 0, "summary": "ok"}

    _patch_dispatcher_provider(monkeypatch, provider)
    return_code = main(["fix", "--code", "--apply", "--path", str(tmp_path)])
    assert return_code == 0
    assert captured
    options = captured[-1]
    assert options.get("code") is True
    assert options.get("dry_run") is False
    assert options.get("apply") is True


def test_fix_write_backwards_compatibility(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setattr("verity.cli._pro_plugin_available", lambda: True)
    captured: list[dict[str, Any]] = []

    def provider(options: dict[str, Any]) -> dict[str, Any]:
        captured.append(options)
        return {"ok": True, "exit_code": 0, "summary": "ok"}

    _patch_dispatcher_provider(monkeypatch, provider)
    return_code = main(["fix", "--path", str(tmp_path), "--write"])
    assert return_code == 0
    assert captured
    options = captured[-1]
    assert options.get("write") is True
