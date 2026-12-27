"""ATDD tests for M66 verity discover and unified execution backends."""
from __future__ import annotations

import ast
import importlib
import json
import os
import subprocess
import sys
import textwrap
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest

SENTINEL_SECRET = "sk-test-sentinel-m66-987654321"


# ---------------------------------------------------------------------------
# AC-66.1: verity discover probes and caches targets
# ---------------------------------------------------------------------------


def test_discover_json_probes_and_caches_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-66.1: discover probes concurrently, classifies states, caches."""
    from verity.discovery import cli_agents as mod

    verity_dir = tmp_path / ".verity"
    verity_dir.mkdir(parents=True, exist_ok=True)
    preexisting = {
        "/fake/bin|123|456": {
            "binary_path": "/fake/bin",
            "result": {"available": True},
        }
    }
    (verity_dir / "probe_cache.json").write_text(
        json.dumps(preexisting), encoding="utf-8"
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    good = bin_dir / "claude"
    good.write_text("#!/bin/sh\necho 1.2.3\n", encoding="utf-8")
    good.chmod(0o755)
    broken = bin_dir / "codex"
    broken.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    broken.chmod(0o755)
    no_auth = bin_dir / "gemini"
    no_auth.write_text("#!/bin/sh\necho 0.9\n", encoding="utf-8")
    no_auth.chmod(0o755)

    # Isolate PATH to the synthetic bin dir so the probe results do not
    # depend on which real CLI agents happen to be installed on this host.
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("ANTHROPIC_API_KEY", SENTINEL_SECRET)
    for key in (
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "CURSOR_API_KEY",
        "DEEPSEEK_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    security_calls: list[str] = []
    real_run = subprocess.run

    def fake_run(
        cmd: Any, *args: Any, **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        text = (
            " ".join(str(p) for p in cmd)
            if isinstance(cmd, (list, tuple))
            else str(cmd)
        )
        if "/usr/bin/security" in text or "find-generic-password" in text:
            security_calls.append(text)
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *a: Any) -> bool:
            return False

        def close(self) -> None:
            return None

    def fake_urlopen(
        url: Any, timeout: float | None = None, *a: Any, **k: Any
    ) -> _FakeResp:
        return _FakeResp(
            b'{"models":[{"name":"llama3"},{"name":"qwen"}]}'
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    from verity.cli import main

    rc = main(["discover", "--format", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "targets" in payload
    by_name = {t["name"]: t for t in payload["targets"]}

    assert by_name["claude"]["status"] == "READY_UNVERIFIED"
    assert by_name["codex"]["status"] == "BROKEN_SHIM"
    assert by_name["gemini"]["status"] == "NEEDS_AUTH"
    assert by_name["aider"]["status"] == "NOT_INSTALLED"
    assert by_name["ollama"]["status"] == "READY_UNVERIFIED"
    assert "llama3" in by_name["ollama"]["models"]

    assert not security_calls, "discover must not call macOS Keychain"
    assert SENTINEL_SECRET not in out

    cache_blob = (verity_dir / "probe_cache.json").read_text(encoding="utf-8")
    assert SENTINEL_SECRET not in cache_blob
    cache_data = json.loads(cache_blob)
    assert "/fake/bin|123|456" in cache_data, "doctor entries preserved"
    assert "cli_agents" in cache_data
    assert isinstance(cache_data["cli_agents"], dict)


# ---------------------------------------------------------------------------
# AC-66.2: ACP backend cancels on max_internal_steps
# ---------------------------------------------------------------------------


class _MockAcpDriver:
    def __init__(self, steps: int) -> None:
        self.steps = steps
        self.calls: list[str] = []
        self.cancelled = False

    async def initialize(self, protocol_version: int) -> None:
        self.calls.append("initialize")

    async def session_new(self, cwd: str) -> str:
        self.calls.append("session/new")
        return "sess-1"

    async def session_prompt(self, session_id: str, prompt: str) -> Any:
        self.calls.append("session/prompt")
        return None

    async def session_cancel(self, session_id: str) -> None:
        self.calls.append("session/cancel")
        self.cancelled = True

    async def stream_steps(self):  # type: ignore[no-untyped-def]
        for i in range(self.steps):
            yield i, f"step-{i}"


def test_acp_backend_cancels_on_max_internal_steps() -> None:
    """AC-66.2: session/cancel emitted exactly when budget is exceeded."""
    from verity.backends.acp import AcpExecutionBackend
    from verity.backends.models import SessionBudget, UnifiedRequest

    driver = _MockAcpDriver(steps=4)
    backend = AcpExecutionBackend(driver_factory=lambda _r: driver)
    req = UnifiedRequest(
        target="acp:gemini",
        prompt="hello",
        cwd=".",
        budget=SessionBudget(max_internal_steps=3),
    )
    events = list(backend.run(req))
    assert "initialize" in driver.calls
    assert "session/new" in driver.calls
    assert "session/prompt" in driver.calls
    assert "session/cancel" in driver.calls
    assert any(e.kind == "cancelled" for e in events)

    benign_driver = _MockAcpDriver(steps=2)
    benign = AcpExecutionBackend(driver_factory=lambda _r: benign_driver)
    req2 = UnifiedRequest(
        target="acp:gemini",
        prompt="hi",
        cwd=".",
        budget=SessionBudget(max_internal_steps=5),
    )
    events2 = list(benign.run(req2))
    assert "session/cancel" not in benign_driver.calls
    assert any(e.kind == "done" for e in events2)


# ---------------------------------------------------------------------------
# AC-66.3: Headless CLI backend isolation / watchdog / streaming
# ---------------------------------------------------------------------------


def _python_agent_script(src: str) -> tuple[str, tuple[str, ...]]:
    return sys.executable, ("-c", textwrap.dedent(src))


def test_headless_cli_backend_isolation_watchdog_and_streaming() -> None:
    """AC-66.3: JSONL streaming completes cleanly with zero orphan procs."""
    from verity.backends.cli_adapter import HeadlessCliBackend
    from verity.backends.models import (
        ExecutionBackend,
        SessionBudget,
        StreamEvent,
        UnifiedRequest,
    )

    exe, args = _python_agent_script(
        """
        import sys, time
        for i in range(2):
            sys.stdout.write('{"type":"text","msg":"hello %d"}\\n' % i)
            sys.stdout.flush()
            time.sleep(0.02)
        """
    )
    backend = HeadlessCliBackend(agent_commands={"claude": (exe, *args)})
    assert isinstance(backend, ExecutionBackend)
    assert backend.can_handle("agent:claude")
    assert backend.can_handle("cli:claude")

    req = UnifiedRequest(
        target="agent:claude",
        prompt="hi",
        budget=SessionBudget(
            first_byte_timeout_s=5,
            idle_timeout_s=5,
            turn_timeout_s=10,
        ),
    )
    events = list(backend.run(req))
    kinds = [e.kind for e in events]
    assert "done" in kinds
    assert any("hello 0" in e.data for e in events)
    assert all(isinstance(e, StreamEvent) for e in events)


def test_headless_cli_backend_fail_fast_auth_patterns() -> None:
    """AC-66.3: auth/login patterns trigger immediate kill."""
    from verity.backends.cli_adapter import HeadlessCliBackend
    from verity.backends.models import SessionBudget, UnifiedRequest

    exe, args = _python_agent_script(
        """
        import sys, time
        sys.stdout.write("Please log in. Not logged in. Press Enter to continue\\n")
        sys.stdout.flush()
        time.sleep(30)
        """
    )
    backend = HeadlessCliBackend(agent_commands={"claude": (exe, *args)})
    req = UnifiedRequest(
        target="agent:claude",
        prompt="x",
        budget=SessionBudget(
            first_byte_timeout_s=3,
            idle_timeout_s=3,
            turn_timeout_s=10,
        ),
    )
    t0 = time.monotonic()
    events = list(backend.run(req))
    elapsed = time.monotonic() - t0
    assert elapsed < 5, "fail-fast must kill promptly"
    assert any(e.kind == "error" for e in events)
    assert any(
        e.metadata.get("reason") == "auth_or_prompt_fail_fast"
        for e in events
    )


def test_headless_cli_backend_idle_timeout_kills_process() -> None:
    """AC-66.3: watchdog kills a silent, hung subprocess quickly."""
    from verity.backends.cli_adapter import HeadlessCliBackend
    from verity.backends.models import SessionBudget, UnifiedRequest

    exe, args = _python_agent_script(
        """
        import time
        time.sleep(30)
        """
    )
    backend = HeadlessCliBackend(agent_commands={"claude": (exe, *args)})
    req = UnifiedRequest(
        target="agent:claude",
        prompt="x",
        budget=SessionBudget(
            first_byte_timeout_s=0.5,
            idle_timeout_s=0.5,
            turn_timeout_s=1.5,
        ),
    )
    t0 = time.monotonic()
    events = list(backend.run(req))
    elapsed = time.monotonic() - t0
    assert any(e.kind == "error" for e in events)
    assert elapsed < 5, "watchdog must terminate hung process quickly"


def test_headless_cli_backend_pty_fallback_runs() -> None:
    """AC-66.3: pty.openpty() fallback injects TERM/NO_COLOR/CI env."""
    if sys.platform == "win32":
        pytest.skip("pty only available on POSIX")
    from verity.backends.cli_adapter import HeadlessCliBackend
    from verity.backends.models import SessionBudget, UnifiedRequest

    exe, args = _python_agent_script(
        """
        import os, sys
        assert os.environ.get("TERM") == "dumb", os.environ.get("TERM")
        assert os.environ.get("NO_COLOR") == "1"
        assert os.environ.get("CI") == "1"
        sys.stdout.write("line-from-pty\\n")
        sys.stdout.flush()
        """
    )
    backend = HeadlessCliBackend(
        agent_commands={"agy": (exe, *args)}, use_pty=True
    )
    req = UnifiedRequest(
        target="agent:agy",
        prompt="x",
        budget=SessionBudget(
            first_byte_timeout_s=5,
            idle_timeout_s=5,
            turn_timeout_s=10,
        ),
    )
    events = list(backend.run(req))
    assert any("line-from-pty" in e.data for e in events)


# ---------------------------------------------------------------------------
# AC-66.4: Reusable component boundary + multi-OS support
# ---------------------------------------------------------------------------


def test_reusable_component_boundary_and_multi_os_support() -> None:
    """AC-66.4: no forbidden imports; Windows import safety; cross-OS kill."""
    # (1) Windows-side import safety: verity.backends must not require pty.
    orig_platform = sys.platform
    orig_pty = sys.modules.get("pty")
    try:
        sys.platform = "win32"
        sys.modules["pty"] = None  # type: ignore[assignment]
        for name in list(sys.modules):
            if name.startswith("verity.backends"):
                sys.modules.pop(name, None)
        importlib.import_module("verity.backends")
    finally:
        sys.platform = orig_platform
        if orig_pty is not None:
            sys.modules["pty"] = orig_pty
        else:
            sys.modules.pop("pty", None)
        for name in list(sys.modules):
            if name.startswith("verity.backends"):
                sys.modules.pop(name, None)
        importlib.import_module("verity.backends")

    # (2) Static import boundary: no verity.cli/scanner/mcp_server imports.
    backends_dir = Path("src/verity/backends")
    forbidden = {
        "verity.cli",
        "verity.scanner",
        "verity.mcp_server",
        "verity_pro",
        "verity_lite",
    }
    for py in backends_dir.glob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, (
                        f"{py.name} imports {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for f in forbidden:
                    assert not mod.startswith(f), (
                        f"{py.name} imports from {mod}"
                    )

    # (3) OS-aware fallback bin directories.
    from verity.discovery.cli_agents import get_fallback_bin_dirs

    win = get_fallback_bin_dirs(
        platform="win32",
        env={"LOCALAPPDATA": "C:/Local", "APPDATA": "C:/Roaming"},
    )
    assert any("Programs" in str(p) for p in win)
    nix = get_fallback_bin_dirs(
        platform="darwin", env={"HOME": "/Users/test"}
    )
    assert any(".local" in str(p) for p in nix)

    # (4) Cross-OS teardown dispatch.
    from verity.backends.cli_adapter import terminate_process_tree

    class _FakeProc:
        pid = 12345

        def poll(self) -> int | None:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    # Windows: taskkill /T /F
    calls: list[Any] = []
    real_run = subprocess.run

    def fake_run(cmd: Any, *a: Any, **k: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

    try:
        sys.platform = "win32"
        subprocess.run = fake_run  # type: ignore[assignment]
        terminate_process_tree(_FakeProc())
        assert any(
            isinstance(c, list) and c[0] == "taskkill" and "/T" in c
            for c in calls
        )
    finally:
        subprocess.run = real_run  # type: ignore[assignment]
        sys.platform = orig_platform

    # POSIX: os.killpg
    pgid_calls: list[tuple[int, int]] = []
    orig_killpg = os.killpg

    def fake_killpg(pgid: int, sig: int) -> None:
        pgid_calls.append((pgid, sig))

    try:
        os.killpg = fake_killpg  # type: ignore[assignment]
        terminate_process_tree(_FakeProc())
        assert pgid_calls, "POSIX path must call os.killpg"
    finally:
        os.killpg = orig_killpg  # type: ignore[assignment]
