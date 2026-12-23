"""Locked ATDD unit tests for TASK-49: verity-mcp entrypoint and PyApp release workflow."""

from __future__ import annotations

import importlib
import os
import stat
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

import verity.cli
from verity import __version__

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
MAIN_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "workflow.yaml"


def _raw_on(workflow: dict[str, Any]) -> Any:
    """Return the ``on`` section, tolerating PyYAML's boolean ``True`` key."""
    if "on" in workflow:
        return workflow["on"]
    return workflow.get(True)


def _iter_job_steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect all step mappings across all jobs in a workflow."""
    steps: list[dict[str, Any]] = []
    for job in workflow.get("jobs", {}).values():
        if isinstance(job, dict):
            for step in job.get("steps", []):
                if isinstance(step, dict):
                    steps.append(step)
    return steps


def _collect_env_vars(workflow: dict[str, Any]) -> dict[str, Any]:
    """Collect workflow-, job-, and step-level ``env`` mappings."""
    merged: dict[str, Any] = {}
    if isinstance(workflow.get("env"), dict):
        merged.update(workflow["env"])
    for job in workflow.get("jobs", {}).values():
        if not isinstance(job, dict):
            continue
        if isinstance(job.get("env"), dict):
            merged.update(job["env"])
        for step in job.get("steps", []):
            if isinstance(step, dict) and isinstance(step.get("env"), dict):
                merged.update(step["env"])
    return merged


def _collect_matrix_strings(workflow: dict[str, Any]) -> set[str]:
    """Collect all string values declared inside job ``strategy.matrix`` blocks."""
    found: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            found.add(node)
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            for value in node.values():
                _walk(value)

    for job in workflow.get("jobs", {}).values():
        if isinstance(job, dict):
            strategy = job.get("strategy")
            if isinstance(strategy, dict) and "matrix" in strategy:
                _walk(strategy["matrix"])
    return found


def test_pyproject_declares_verity_mcp_entrypoint() -> None:
    """AC-49.1: pyproject.toml exposes ``verity-mcp`` pointing to ``verity.entrypoint:main``."""
    with PYPROJECT_PATH.open("rb") as handle:
        data = tomllib.load(handle)

    project = data["project"]
    assert project["scripts"]["verity-mcp"] == "verity.entrypoint:main"


@pytest.mark.parametrize("cli_args", [[], ["stdio"]])
def test_entrypoint_routes_stdio_and_default_to_cli_serve(
    monkeypatch: pytest.MonkeyPatch,
    cli_args: list[str],
) -> None:
    """AC-49.1: empty args and ``stdio`` set PYTHONUNBUFFERED=1 and route to ``serve --transport stdio``."""
    entrypoint = importlib.import_module("verity.entrypoint")

    captured_argv: list[str] = []

    def _fake_cli_main(argv: list[str] | None = None) -> int:
        captured_argv.extend(argv or [])
        return 0

    monkeypatch.delenv("PYTHONUNBUFFERED", raising=False)
    monkeypatch.setattr(verity.cli, "main", _fake_cli_main)

    exit_code = entrypoint.main(cli_args)

    assert exit_code == 0
    assert os.environ.get("PYTHONUNBUFFERED") == "1"
    assert captured_argv == ["serve", "--transport", "stdio"]


@pytest.mark.parametrize("flag", ["-V", "--version"])
def test_entrypoint_version_flag(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag: str,
) -> None:
    """AC-49.1: ``-V``/``--version`` prints the version and exits without calling CLI."""
    entrypoint = importlib.import_module("verity.entrypoint")
    cli_called = False

    def _fake_cli_main(argv: list[str] | None = None) -> int:
        nonlocal cli_called
        cli_called = True
        return 0

    monkeypatch.setattr(verity.cli, "main", _fake_cli_main)

    with pytest.raises(SystemExit) as exc_info:
        entrypoint.main([flag])

    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out
    assert cli_called is False


def test_entrypoint_routes_http_with_host_and_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC-49.2: ``http --host ... --port ...`` routes to ``serve --transport http ...``."""
    entrypoint = importlib.import_module("verity.entrypoint")

    captured_argv: list[str] = []

    def _fake_cli_main(argv: list[str] | None = None) -> int:
        captured_argv.extend(argv or [])
        return 0

    monkeypatch.setattr(verity.cli, "main", _fake_cli_main)

    exit_code = entrypoint.main(["http", "--host", "127.0.0.1", "--port", "8000"])

    assert exit_code == 0
    assert captured_argv == [
        "serve",
        "--transport",
        "http",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
    ]


def test_entrypoint_setup_routes_to_init_and_generates_desktop_scripts(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """AC-49.3: ``setup`` routes to ``init`` and Desktop HTTP scripts are created with exec bits."""
    entrypoint = importlib.import_module("verity.entrypoint")

    desktop_direct = tmp_path / "desktop_direct"
    desktop_direct.mkdir()
    entrypoint.generate_desktop_scripts(desktop_direct, host="127.0.0.1", port=8000)

    expected_files = (
        "Start-Verity-HTTP.command",
        "Stop-Verity-HTTP.command",
        "Start-Verity-HTTP.bat",
        "Stop-Verity-HTTP.bat",
    )
    for filename in expected_files:
        script_path = desktop_direct / filename
        assert script_path.is_file(), f"Missing generated desktop script: {filename}"
        if filename.endswith(".command"):
            mode = script_path.stat().st_mode
            assert mode & stat.S_IXUSR, f"{filename} must be executable"

    for start_name in ("Start-Verity-HTTP.command", "Start-Verity-HTTP.bat"):
        content = (desktop_direct / start_name).read_text(encoding="utf-8")
        assert "127.0.0.1" in content
        assert "8000" in content
        assert "verity-mcp http" in content

    captured_argv: list[str] = []

    def _fake_cli_main(argv: list[str] | None = None) -> int:
        captured_argv.extend(argv or [])
        return 0

    setup_desktop = tmp_path / "desktop_setup"
    setup_desktop.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(verity.cli, "main", _fake_cli_main)

    exit_code = entrypoint.main(
        ["setup", "--non-interactive", "--yes", "--desktop-dir", str(setup_desktop)]
    )

    assert exit_code == 0
    assert captured_argv
    assert captured_argv[0] == "init"
    assert "--non-interactive" in captured_argv
    assert "--yes" in captured_argv


def test_release_workflow_matrix_and_pyapp_config() -> None:
    """AC-49.4: release.yml configures PyApp build matrix, triggers, checksums, and release upload."""
    assert RELEASE_WORKFLOW_PATH.is_file(), f"Missing workflow: {RELEASE_WORKFLOW_PATH}"
    workflow = yaml.safe_load(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)

    on_section = _raw_on(workflow)
    assert isinstance(on_section, dict)
    assert "workflow_call" in on_section
    assert "workflow_dispatch" in on_section
    workflow_call_cfg = on_section["workflow_call"] or {}
    assert "tag_name" in (workflow_call_cfg.get("inputs") or {})

    steps = _iter_job_steps(workflow)
    uses_refs = [step.get("uses", "") for step in steps if isinstance(step.get("uses"), str)]
    assert "actions/checkout@v5" in uses_refs
    assert "astral-sh/setup-uv@v7" in uses_refs

    env_vars = _collect_env_vars(workflow)
    expected_pyapp_env = {
        "PYAPP_PYTHON_VERSION": "3.12",
        "PYAPP_PROJECT_NAME": "verity-mcp",
        "PYAPP_EXEC_SPEC": "verity.entrypoint:main",
        "PYAPP_DISTRIBUTION_EMBED": "true",
        "PYAPP_SKIP_INSTALL": "false",
    }
    for key, value in expected_pyapp_env.items():
        assert env_vars.get(key) == value, f"Expected env {key}={value!r}, got {env_vars.get(key)!r}"

    matrix_strings = _collect_matrix_strings(workflow)
    expected_artifacts = (
        "verity-mcp-darwin-arm64",
        "verity-mcp-darwin-amd64",
        "verity-mcp-windows-amd64.exe",
        "verity-mcp-linux-amd64",
    )
    for artifact in expected_artifacts:
        assert artifact in matrix_strings, f"Missing matrix artifact {artifact!r}"

    all_runs = "\n".join(
        step.get("run", "") for step in steps if isinstance(step.get("run"), str)
    )
    assert "SHA256SUMS-binaries.txt" in all_runs
    assert "gh release upload" in all_runs


def test_workflow_yaml_calls_release_workflow() -> None:
    """AC-49.4: workflow.yaml invokes ./.github/workflows/release.yml after github-release."""
    workflow = yaml.safe_load(MAIN_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)

    jobs = workflow.get("jobs", {})
    assert isinstance(jobs, dict)

    calling_jobs = [
        job
        for job in jobs.values()
        if isinstance(job, dict)
        and job.get("uses") == "./.github/workflows/release.yml"
        and (
            job.get("needs") == "github-release"
            or (isinstance(job.get("needs"), list) and "github-release" in job["needs"])
        )
    ]
    assert calling_jobs, "Expected a job in workflow.yaml with needs: github-release and uses: ./.github/workflows/release.yml"
