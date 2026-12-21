"""ATDD contract tests for ``verity scan --explain`` CLI wiring and rendering."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pytest

from verity import cli
from verity.mcp_server.tools import VerityToolDispatcher
from verity.reporting.markdown import render_scan_markdown
from verity.reporting.terminal import render_scan_terminal

_MOCK_EXPLANATION = "MOCK_NON_NORMATIVE_EXPLANATION"
_MOCK_AI_SUMMARY = "MOCK_AI_TRIAGE_SUMMARY"
_MOCK_AI_DETAIL = "MOCK_AI_TRIAGE_DETAIL"


def _write_secret_config(tmp_path: Path) -> Path:
    """Create a minimal MCP config that deterministically yields one finding."""
    config = {
        "mcpServers": {
            "explain-demo": {
                "command": "npx",
                "args": ["-y", "explain-demo-server"],
                "env": {
                    "OPENAI_API_KEY": (
                        "sk-proj-9f8e7d6c5b4a3210fedcba9876543210"
                    ),
                },
            }
        }
    }
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def _scan_args(
    config_path: Path,
    *,
    explain: bool,
    llm_provider: str = "ollama",
    llm_model: str | None = None,
) -> argparse.Namespace:
    """Build a Namespace accepted by ``verity.cli._cmd_scan``."""
    return argparse.Namespace(
        command="scan",
        config_file=None,
        schema_file=None,
        path=[str(config_path)],
        root=None,
        config=None,
        ignore_file=None,
        format="json",
        output=None,
        fail_on_findings=False,
        fail_on_severity=None,
        fail_on=None,
        fail_on_new=False,
        save_baseline=None,
        baseline=None,
        show_suppressed=False,
        strict_policy=False,
        no_inline_ignores=False,
        no_default_ignores=False,
        offline=True,
        live_probe=False,
        skills=False,
        toxic_flows=False,
        client=None,
        scan_global=False,
        typosquat_threshold=None,
        min_reputation_score=None,
        call_analysis=None,
        reachable_only=False,
        manifest=None,
        scanners=None,
        compliance=None,
        fail_on_non_compliant=False,
        save_inventory_baseline=None,
        compare_inventory_baseline=None,
        fail_on_drift=False,
        view=False,
        visualize_ansi_codes=False,
        llm_assist=False,
        llm_provider=llm_provider,
        llm_model=llm_model,
        fail_on_advisory=False,
        explain=explain,
        targets=None,
    )


def _run_scan_json(
    capsys: pytest.CaptureFixture[str],
    args: argparse.Namespace,
) -> tuple[int, dict[str, Any]]:
    rc = cli._cmd_scan(args)
    captured = capsys.readouterr()
    return rc, json.loads(captured.out)


def _verdict(report: dict[str, Any]) -> Any:
    return report.get("verdict", (report.get("summary") or {}).get("verdict"))


def _findings(include_explanations: bool) -> list[dict[str, Any]]:
    first: dict[str, Any] = {
        "rule_id": "VERITY-TEST-001",
        "severity": "HIGH",
        "title": "Suspicious tool",
        "message": "Suspicious tool behavior",
        "file_path": "a.py",
        "line_number": 10,
        "remediation": "Fix it.",
    }
    second: dict[str, Any] = {
        "rule_id": "VERITY-TEST-002",
        "severity": "LOW",
        "title": "Informational tool",
        "message": "Informational behavior",
        "file_path": "b.py",
        "line_number": 20,
        "remediation": "Review it.",
    }
    if include_explanations:
        first["explanation"] = _MOCK_EXPLANATION
        second["ai_triage"] = {
            "summary": _MOCK_AI_SUMMARY,
            "explanation": _MOCK_AI_DETAIL,
        }
    return [first, second]


def _report(include_explanations: bool) -> dict[str, Any]:
    findings = _findings(include_explanations)
    return {
        "summary": {
            "scanned_files_count": 2,
            "total_findings": len(findings),
            "scan_duration_ms": 1.25,
            "error_count": 0,
            "severity_counts": {
                "CRITICAL": 0,
                "HIGH": 1,
                "MEDIUM": 0,
                "LOW": 1,
                "INFO": 0,
            },
        },
        "findings": findings,
        "scanned_files": ["a.py", "b.py"],
    }


def test_cli_scan_explain_delegates_to_pro_provider_without_altering_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_path = _write_secret_config(tmp_path)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: True)

    explain_calls: list[dict[str, Any]] = []
    original_execute_tool = VerityToolDispatcher.execute_tool

    def fake_execute_tool(
        self: VerityToolDispatcher,
        tool_name: str,
        *args: Any,
        **kwargs: Any,
    ) -> dict[str, Any]:
        payload = args[0] if args else kwargs.get("payload", {})
        if (
            tool_name == "verity_remediation_ops"
            and isinstance(payload, dict)
            and payload.get("action") == "explain_finding_context"
        ):
            options = payload.get("options") or {}
            explain_calls.append(dict(options) if isinstance(options, dict) else {})
            return {
                "ok": True,
                "action": "explain_finding_context",
                "non_normative": True,
                "explanation": _MOCK_EXPLANATION,
                "ai_triage": {
                    "summary": _MOCK_AI_SUMMARY,
                    "explanation": _MOCK_AI_DETAIL,
                },
            }
        return original_execute_tool(self, tool_name, *args, **kwargs)

    monkeypatch.setattr(VerityToolDispatcher, "execute_tool", fake_execute_tool)

    rc_baseline, baseline = _run_scan_json(
        capsys,
        _scan_args(config_path, explain=False),
    )
    assert rc_baseline == 0
    assert explain_calls == []

    rc_explain, explained = _run_scan_json(
        capsys,
        _scan_args(
            config_path,
            explain=True,
            llm_provider="mock-provider",
            llm_model="mock-model",
        ),
    )
    assert rc_explain == 0
    assert explain_calls, "expected explain_finding_context delegation"
    assert any(
        call.get("provider") == "mock-provider"
        and call.get("model") == "mock-model"
        for call in explain_calls
    )

    serialized = json.dumps(explained)
    assert _MOCK_EXPLANATION in serialized or _MOCK_AI_SUMMARY in serialized

    assert explained["summary"]["total_findings"] == baseline["summary"]["total_findings"]
    assert (
        explained["summary"]["severity_counts"]
        == baseline["summary"]["severity_counts"]
    )
    assert len(explained["findings"]) == len(baseline["findings"])
    assert _verdict(explained) == _verdict(baseline)


def test_cli_scan_explain_pro_absent_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    monkeypatch.chdir(clean_dir)
    monkeypatch.setattr(cli, "_pro_plugin_available", lambda: False)
    monkeypatch.setattr(cli, "_iter_plugin_entry_points", lambda: [])

    rc = cli.main(["scan", str(clean_dir), "--explain"])
    out = capsys.readouterr().out

    assert rc == 2
    payload = json.loads(out)
    assert payload["error"] == "PRO_FEATURE_REQUIRED"


def test_render_scan_markdown_includes_non_normative_explanation_when_present() -> None:
    rendered = render_scan_markdown(_report(include_explanations=True))
    lowered = rendered.lower()

    assert "non-normative" in lowered
    assert "ai triage" in lowered or "explanation" in lowered
    assert _MOCK_EXPLANATION in rendered
    assert _MOCK_AI_SUMMARY in rendered or _MOCK_AI_DETAIL in rendered


def test_render_scan_markdown_omits_explanation_when_absent() -> None:
    rendered = render_scan_markdown(_report(include_explanations=False))
    lowered = rendered.lower()

    assert "non-normative" not in lowered
    assert "ai triage" not in lowered
    assert "explanation" not in lowered


def test_render_scan_terminal_includes_non_normative_explanation_when_present() -> None:
    rendered = render_scan_terminal(_report(include_explanations=True))
    lowered = rendered.lower()

    assert "non-normative" in lowered
    assert _MOCK_EXPLANATION in rendered
    assert _MOCK_AI_SUMMARY in rendered or _MOCK_AI_DETAIL in rendered


def test_render_scan_terminal_omits_explanation_when_absent() -> None:
    rendered = render_scan_terminal(_report(include_explanations=False))
    lowered = rendered.lower()

    assert "non-normative" not in lowered
    assert "ai triage" not in lowered
    assert "explanation" not in lowered
