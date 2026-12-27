"""ATDD tests for M63 ``verity doctor`` diagnostics and spawnability probes."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import pytest

SENTINEL_SECRET = "sk-test-sentinel-secret-987654"
OLLAMA_BODY = b'{"models": []}'
OPENAI_BODY = b'{"choices": [{"message": {"content": "OK"}}]}'


def _invoke_cli(argv: list[str]) -> int:
    """Invoke ``verity.cli.main`` and normalise ``SystemExit`` to an int."""
    from verity.cli import main

    try:
        result = main(argv)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 0 if code in (None, 0) else 1
    return result if isinstance(result, int) else 0


def _as_command_text(cmd: Any) -> str:
    """Render a subprocess command as a single searchable string."""
    if isinstance(cmd, str):
        return cmd
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(part) for part in cmd)
    return str(cmd)


class _FakeResponse:
    """Minimal stand-in for the object returned by ``urlopen``."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def close(self) -> None:
        return None


def _spy_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    log: list[tuple[str, dict[str, Any]]],
    *,
    stdout: str = "",
    extra_modules: tuple[Any, ...] = (),
) -> None:
    """Patch ``subprocess`` so no real commands run and calls are recorded."""

    def fake_run(
        cmd: Any, *args: Any, **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        text = _as_command_text(cmd)
        log.append((text, dict(kwargs)))
        return subprocess.CompletedProcess(
            args=text, returncode=0, stdout=stdout, stderr=""
        )

    def fake_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        text = _as_command_text(cmd)
        log.append((text, dict(kwargs)))

        class _Process:
            returncode = 0
            pid = 1

            def communicate(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
                return (stdout, "")

            def wait(self, *args: Any, **kwargs: Any) -> int:
                return 0

            def poll(self) -> int:
                return 0

            def terminate(self) -> None:
                return None

            def kill(self) -> None:
                return None

            def __enter__(self) -> _Process:
                return self

            def __exit__(self, *exc: Any) -> bool:
                return False

        return _Process()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    for module in extra_modules:
        if hasattr(module, "run"):
            monkeypatch.setattr(module, "run", fake_run)
        if hasattr(module, "Popen"):
            monkeypatch.setattr(module, "Popen", fake_popen)


def _spy_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    log: list[tuple[str, float | None]],
    *,
    responses: dict[str, bytes] | None = None,
    default_response: bytes = b"{}",
    extra_modules: tuple[Any, ...] = (),
) -> None:
    """Patch ``urllib.request.urlopen`` to record calls and serve canned bodies."""
    mapping = responses or {}

    def fake_urlopen(
        url: Any,
        timeout: float | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> _FakeResponse:
        url_str = getattr(url, "full_url", None) or str(url)
        log.append((url_str, timeout))
        for needle, body in mapping.items():
            if needle in url_str:
                return _FakeResponse(body)
        return _FakeResponse(default_response)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    for module in extra_modules:
        if hasattr(module, "urlopen"):
            monkeypatch.setattr(module, "urlopen", fake_urlopen)


def test_doctor_json_reports_health_without_keychain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-63.1: doctor emits structured JSON health without Keychain or secrets."""
    from verity.onboarding import doctor as doctor_module

    assert doctor_module is not None

    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"demo": {"command": "demo-mcp", "args": []}}}
        ),
        encoding="utf-8",
    )
    (tmp_path / "SKILL.md").write_text("# Demo skill\n", encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", SENTINEL_SECRET)
    monkeypatch.chdir(tmp_path)

    command_log: list[tuple[str, dict[str, Any]]] = []
    _spy_subprocess(monkeypatch, command_log, extra_modules=(doctor_module,))

    url_log: list[tuple[str, float | None]] = []
    _spy_urlopen(
        monkeypatch,
        url_log,
        responses={"/api/tags": OLLAMA_BODY},
        default_response=OLLAMA_BODY,
        extra_modules=(doctor_module,),
    )

    return_code = _invoke_cli(["doctor", "--format", "json"])
    assert return_code == 0

    raw_stdout = capsys.readouterr().out
    payload = json.loads(raw_stdout)
    assert isinstance(payload, dict)

    serialized = json.dumps(payload).lower()

    assert any(
        token in serialized for token in ("config", "workspace", "project")
    )
    assert "skill" in serialized
    assert any(token in serialized for token in ("spawn", "probe", "mcp"))
    assert "ollama" in serialized
    assert any(token in serialized for token in ("auth", "credential", "env"))

    assert SENTINEL_SECRET not in raw_stdout

    joined_commands = " ".join(cmd for cmd, _ in command_log)
    assert "/usr/bin/security" not in joined_commands
    assert "find-generic-password" not in joined_commands

    for url_str, timeout in url_log:
        if "/api/tags" in url_str:
            assert timeout is not None
            assert timeout <= 0.3


def test_doctor_probe_cache_keyed_by_mtime_ns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC-63.2: probe cache keyed by (binary_path, st_mtime_ns, st_size)."""
    from verity.onboarding import doctor as doctor_module

    assert doctor_module is not None

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_bin = bin_dir / "fake-doctor-cli"
    fake_bin.write_text("#!/bin/sh\necho 1.0.0\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"fake": {"command": "fake-doctor-cli", "args": []}}}
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv(
        "PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
    )
    monkeypatch.chdir(tmp_path)

    command_log: list[tuple[str, dict[str, Any]]] = []
    _spy_subprocess(
        monkeypatch,
        command_log,
        stdout="1.0.0\n",
        extra_modules=(doctor_module,),
    )

    url_log: list[tuple[str, float | None]] = []
    _spy_urlopen(
        monkeypatch,
        url_log,
        responses={"/api/tags": OLLAMA_BODY},
        default_response=OLLAMA_BODY,
        extra_modules=(doctor_module,),
    )

    def probe_count() -> int:
        return sum(
            1 for cmd, _ in command_log if "fake-doctor-cli" in cmd
        )

    cache_path = tmp_path / ".verity" / "probe_cache.json"

    first_rc = _invoke_cli(["doctor", "--format", "json"])
    assert first_rc == 0

    assert cache_path.exists(), "probe cache was not written"
    first_cache_blob = json.dumps(
        json.loads(cache_path.read_text(encoding="utf-8"))
    )

    stat_result = fake_bin.stat()
    candidate_paths = {str(fake_bin), str(fake_bin.resolve())}
    assert any(path in first_cache_blob for path in candidate_paths)
    assert str(stat_result.st_mtime_ns) in first_cache_blob
    assert str(stat_result.st_size) in first_cache_blob

    first_probe_count = probe_count()
    assert first_probe_count >= 1, "cold cache should probe the binary"

    second_rc = _invoke_cli(["doctor", "--format", "json"])
    assert second_rc == 0
    assert probe_count() == first_probe_count, "warm run must reuse the cache"

    os.utime(
        fake_bin,
        ns=(stat_result.st_atime_ns, stat_result.st_mtime_ns + 5_000_000_000),
    )
    bumped_stat = fake_bin.stat()
    assert bumped_stat.st_mtime_ns != stat_result.st_mtime_ns

    third_rc = _invoke_cli(["doctor", "--format", "json"])
    assert third_rc == 0
    assert probe_count() > first_probe_count, (
        "bumped mtime_ns must invalidate and re-probe"
    )

    third_cache_blob = json.dumps(
        json.loads(cache_path.read_text(encoding="utf-8"))
    )
    assert str(bumped_stat.st_mtime_ns) in third_cache_blob


def test_doctor_smoke_gated_and_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-63.3: --smoke is opt-in and runs inside an isolated TemporaryDirectory."""
    from verity.onboarding import doctor as doctor_module

    assert doctor_module is not None

    monkeypatch.chdir(tmp_path)

    command_log: list[tuple[str, dict[str, Any]]] = []
    _spy_subprocess(
        monkeypatch,
        command_log,
        stdout="OK\n",
        extra_modules=(doctor_module,),
    )

    url_log: list[tuple[str, float | None]] = []
    _spy_urlopen(
        monkeypatch,
        url_log,
        responses={
            "/api/tags": OLLAMA_BODY,
            "/api/chat": b'{"message": {"content": "OK"}}',
            "/api/generate": b'{"response": "OK"}',
            "chat/completions": OPENAI_BODY,
            "completions": OPENAI_BODY,
        },
        default_response=OPENAI_BODY,
        extra_modules=(doctor_module,),
    )

    default_rc = _invoke_cli(["doctor", "--format", "json"])
    assert default_rc == 0
    capsys.readouterr()

    default_prompts = [
        cmd for cmd, _ in command_log if "Reply with OK." in cmd
    ]
    assert not default_prompts, "default run must not invoke the smoke prompt"

    default_llm_calls = [
        url for url, _ in url_log if "chat" in url or "completions" in url
    ]
    assert not default_llm_calls, "default run must not call paid LLM endpoints"

    command_log.clear()
    url_log.clear()

    created_dirs: list[str] = []
    original_temporary_directory = tempfile.TemporaryDirectory

    def tracking_temporary_directory(*args: Any, **kwargs: Any) -> Any:
        directory = original_temporary_directory(*args, **kwargs)
        created_dirs.append(str(directory.name))
        return directory

    monkeypatch.setattr(
        tempfile, "TemporaryDirectory", tracking_temporary_directory
    )
    if hasattr(doctor_module, "TemporaryDirectory"):
        monkeypatch.setattr(
            doctor_module, "TemporaryDirectory", tracking_temporary_directory
        )

    smoke_rc = _invoke_cli(["doctor", "--format", "json", "--smoke"])
    assert smoke_rc == 0

    smoke_stdout = capsys.readouterr().out
    smoke_payload = json.loads(smoke_stdout)
    assert isinstance(smoke_payload, dict)

    assert "smoke" in json.dumps(smoke_payload).lower()

    assert created_dirs, "--smoke must run inside a TemporaryDirectory"

    workspace_root = Path(tmp_path).resolve().as_posix()
    smoke_prompt_calls = [
        (cmd, kwargs)
        for cmd, kwargs in command_log
        if "Reply with OK." in cmd
    ]
    for _cmd, kwargs in smoke_prompt_calls:
        cwd = kwargs.get("cwd")
        if cwd is None:
            continue
        cwd_posix = Path(cwd).resolve().as_posix()
        resolved_dirs = [Path(d).resolve().as_posix() for d in created_dirs]
        assert any(
            cwd_posix == directory
            or cwd_posix.startswith(directory + "/")
            for directory in resolved_dirs
        ), "smoke subprocess cwd must live inside a TemporaryDirectory"
        assert cwd_posix != workspace_root
