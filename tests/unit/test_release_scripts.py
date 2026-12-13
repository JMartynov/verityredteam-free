"""Unit tests for deterministic release and CI helper scripts."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_module(name: str, filename: str):
    path = SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


release_bump = _load_module("release_bump", "release_bump.py")
wait_ci = _load_module("wait_ci", "wait_ci.py")

PYPROJECT = """[build-system]
requires = ["setuptools>=77.0.0"]
build-backend = "setuptools.build_meta"

[project]
name = "demo"
version = "0.2.22"
dependencies = [
    "packaging>=24.0",
]

[tool.demo]
version = "9.9.9"
"""

INIT = '__version__ = "0.2.22"\n'

README = """![badge](https://img.shields.io/badge/version-0.2.22-blue.svg)

repos:
  - repo: https://github.com/JMartynov/verityredteam-free
    rev: v0.2.22
"""

CLI_REFERENCE = """- (prints `verity 0.2.22` and exits `0`)
| `-V` | flag | — | Print `verity 0.2.22` and exit 0 |

```text
verity 0.2.22 — scan
```

```text
verity 0.2.22 — test
```

```json
{
  "tool": { "name": "verity", "version": "0.2.22" },
  "schema_version": "1.0"
}
```

```json
{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "verity", "version": "0.2.22" } },
  }]
}
```

```yaml
repos:
  - repo: https://github.com/JMartynov/verityredteam-free
    rev: v0.2.22
```
"""

INDEX = """```bash
$ uv run python -c "import verity; print(verity.__version__)"
0.2.22
```

```json
{
  "tool": "verity",
  "version": "0.2.22",
}
```

Gate commits with (`rev: v0.2.22`).
"""

CHANGELOG = "# Changelog\n\nCurrent Version: v0.2.22\n"

SKILL = """---
name: demo
version: 0.2.22
description: demo skill
---

# Demo
"""


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (tmp_path / "uv.lock").write_text('version = "0.2.22"\n', encoding="utf-8")
    (tmp_path / "README.md").write_text(README, encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG, encoding="utf-8")
    init_path = tmp_path / "src" / "verity" / "__init__.py"
    init_path.parent.mkdir(parents=True)
    init_path.write_text(INIT, encoding="utf-8")
    docs = tmp_path / "docs" / "cli"
    docs.mkdir(parents=True)
    (docs / "reference.md").write_text(CLI_REFERENCE, encoding="utf-8")
    (tmp_path / "docs" / "index.md").write_text(INDEX, encoding="utf-8")
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(SKILL, encoding="utf-8")
    return tmp_path


def test_normalize_version_accepts_v_prefix() -> None:
    assert release_bump.normalize_version("v0.2.23") == "0.2.23"
    assert release_bump.normalize_version(" 0.2.23 ") == "0.2.23"
    assert release_bump.normalize_version("1.0.0-rc.1") == "1.0.0-rc.1"


def test_normalize_version_rejects_invalid() -> None:
    with pytest.raises(ValueError):
        release_bump.normalize_version("not-a-version")


def test_discover_version_targets_covers_primary_files(repo: Path) -> None:
    targets = {target.path for target in release_bump.discover_version_targets(repo)}
    assert repo / "pyproject.toml" in targets
    assert repo / "src" / "verity" / "__init__.py" in targets
    assert repo / "uv.lock" not in targets


def test_bump_updates_all_deterministic_targets(repo: Path) -> None:
    result = release_bump.bump_repo(repo, "0.2.23")
    assert result.changed
    assert result.diffs

    pyproject_text = (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.2.23"' in pyproject_text
    assert 'version = "9.9.9"' in pyproject_text
    assert '"packaging>=24.0"' in pyproject_text

    assert '__version__ = "0.2.23"' in (repo / "src" / "verity" / "__init__.py").read_text(
        encoding="utf-8"
    )
    assert (repo / "uv.lock").read_text(encoding="utf-8") == 'version = "0.2.22"\n'

    readme_text = (repo / "README.md").read_text(encoding="utf-8")
    assert "rev: v0.2.23" in readme_text
    assert "badge/version-0.2.23-blue.svg" in readme_text

    cli_text = (repo / "docs" / "cli" / "reference.md").read_text(encoding="utf-8")
    assert "prints `verity 0.2.23`" in cli_text
    assert "Print `verity 0.2.23`" in cli_text
    assert "verity 0.2.23 — scan" in cli_text
    assert "verity 0.2.23 — test" in cli_text
    assert '"tool": { "name": "verity", "version": "0.2.23" }' in cli_text
    assert '"tool": { "driver": { "name": "verity", "version": "0.2.23" } }' in cli_text
    assert '"version": "2.1.0"' in cli_text
    assert '"schema_version": "1.0"' in cli_text
    assert "rev: v0.2.23" in cli_text

    index_text = (repo / "docs" / "index.md").read_text(encoding="utf-8")
    assert "\n0.2.23\n" in index_text
    assert '"version": "0.2.23"' in index_text
    assert "`rev: v0.2.23`" in index_text

    assert "Current Version: v0.2.23" in (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "version: 0.2.23" in (repo / "skills" / "demo" / "SKILL.md").read_text(
        encoding="utf-8"
    )


def test_bump_is_idempotent(repo: Path) -> None:
    release_bump.bump_repo(repo, "0.2.23")
    second = release_bump.bump_repo(repo, "0.2.23")
    assert second.changed == []


def test_dry_run_leaves_files_untouched(repo: Path) -> None:
    before = (repo / "pyproject.toml").read_text(encoding="utf-8")
    result = release_bump.bump_repo(repo, "0.2.23", dry_run=True)
    assert result.dry_run
    assert result.changed
    assert "0.2.23" in result.diffs
    assert (repo / "pyproject.toml").read_text(encoding="utf-8") == before


def test_cli_dry_run_prints_diff(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert release_bump.main(["--repo-root", str(repo), "--dry-run", "0.2.23"]) == 0
    output = capsys.readouterr().out
    assert "0.2.23" in output
    assert "--- " in output
    assert (repo / "pyproject.toml").read_text(encoding="utf-8") == PYPROJECT


def test_cli_applies_changes(repo: Path) -> None:
    assert release_bump.main(["--repo-root", str(repo), "0.2.23"]) == 0
    assert 'version = "0.2.23"' in (repo / "pyproject.toml").read_text(encoding="utf-8")


def test_cli_rejects_invalid_semver(repo: Path) -> None:
    assert release_bump.main(["--repo-root", str(repo), "0.2"]) == 2


def test_check_consistent_passes(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert release_bump.main(["--repo-root", str(repo), "--check"]) == 0
    capsys.readouterr()
    release_bump.bump_repo(repo, "0.2.23")
    assert release_bump.main(["--repo-root", str(repo), "--check"]) == 0
    assert release_bump.main(["--repo-root", str(repo), "--check", "0.2.23"]) == 0


def test_check_detects_drift(repo: Path) -> None:
    release_bump.bump_repo(repo, "0.2.23")
    readme = repo / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8").replace("rev: v0.2.23", "rev: v0.0.1"),
        encoding="utf-8",
    )
    assert release_bump.main(["--repo-root", str(repo), "--check"]) == 1
    assert release_bump.main(["--repo-root", str(repo), "--check", "0.2.24"]) == 1


def test_check_reports_missing_required_target(repo: Path) -> None:
    (repo / "src" / "verity" / "__init__.py").unlink()
    assert release_bump.main(["--repo-root", str(repo), "--check"]) == 1


def test_check_rejects_invalid_version(repo: Path) -> None:
    assert release_bump.main(["--repo-root", str(repo), "--check", "bad"]) == 2


def test_wait_ci_help_exits_zero() -> None:
    with pytest.raises(SystemExit) as excinfo:
        wait_ci.main(["--help"])
    assert excinfo.value.code == 0


def test_parse_args_covers_flags() -> None:
    args = wait_ci.parse_args(
        ["--run-id", "7", "--pypi", "pkg", "1.2.3", "--pypi-only", "--timeout", "5"]
    )
    assert args.run_id == 7
    assert args.pypi == ["pkg", "1.2.3"]
    assert args.pypi_only is True
    assert args.timeout == 5


def test_watch_run_id_success(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(command, **kwargs):
        seen.append(list(command))
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert wait_ci.main(["--run-id", "42", "--timeout", "30"]) == 0
    assert seen == [["gh", "run", "watch", "42", "--exit-status"]]


def test_watch_run_id_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert wait_ci.main(["--run-id", "42", "--timeout", "30"]) == 1


def test_watch_run_id_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert wait_ci.main(["--run-id", "42", "--timeout", "30"]) == 2


def test_auto_resolves_sha_and_run(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(command, **kwargs):
        seen.append(list(command))
        if command[:3] == ["git", "rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(command, 0, stdout="abc123\n", stderr="")
        if command[:3] == ["gh", "run", "list"]:
            return subprocess.CompletedProcess(
                command, 0, stdout='[{"databaseId": 99}]', stderr=""
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert wait_ci.main(["--timeout", "30"]) == 0
    list_command = next(command for command in seen if command[:3] == ["gh", "run", "list"])
    assert "--commit" in list_command
    assert "abc123" in list_command
    assert ["gh", "run", "watch", "99", "--exit-status"] in seen


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def test_pypi_polling_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = [{}, {"releases": {"1.0.0": [{"filename": "pkg-1.0.0.whl"}]}}]
    calls = {"count": 0}

    def fake_urlopen(url: str, timeout: float = 0):
        index = min(calls["count"], len(responses) - 1)
        calls["count"] += 1
        return _FakeResponse(responses[index])

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    assert wait_ci.wait_for_pypi("pkg", "1.0.0", timeout=60, poll_interval=0) == 0
    assert calls["count"] == 2


def test_pypi_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda url, timeout=0: _FakeResponse({"releases": {}})
    )
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    assert wait_ci.wait_for_pypi("pkg", "1.0.0", timeout=0, poll_interval=0) == 2


def test_pypi_after_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        ),
    )
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda url, timeout=0: _FakeResponse(
            {"releases": {"1.0.0": [{"filename": "pkg-1.0.0.whl"}]}}
        ),
    )
    assert wait_ci.main(["--run-id", "5", "--pypi", "pkg", "1.0.0", "--timeout", "30"]) == 0


def test_pypi_only_skips_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called with --pypi-only")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda url, timeout=0: _FakeResponse(
            {"releases": {"1.0.0": [{"filename": "pkg-1.0.0.whl"}]}}
        ),
    )
    assert wait_ci.main(["--pypi-only", "--pypi", "pkg", "1.0.0", "--timeout", "30"]) == 0


def test_pypi_only_requires_package() -> None:
    assert wait_ci.main(["--pypi-only", "--timeout", "5"]) == 2


def test_shell_wrapper_help() -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "wait_ci.sh"
    completed = subprocess.run(
        ["bash", str(script), "--help"], capture_output=True, text=True, check=False
    )
    assert completed.returncode == 0
    assert "usage" in completed.stdout.lower()
