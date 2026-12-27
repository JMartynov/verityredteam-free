"""Headless CLI agent execution backend with isolation and watchdogs."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

from verity.backends.models import StreamEvent, UnifiedRequest

if sys.platform != "win32":  # pragma: no cover - platform dependent
    import pty as _pty
else:  # pragma: no cover - platform dependent
    _pty = None

SUPPORTED_CLI_AGENTS: frozenset[str] = frozenset(
    {"claude", "codex", "gemini", "opencode", "aider", "cursor-agent", "agy"}
)
HANG_PRONE_AGENTS: frozenset[str] = frozenset({"agy"})

FAIL_FAST_PATTERNS: tuple[str, ...] = (
    "not logged in",
    "login required",
    "press enter",
    "authenticate to continue",
    "api key missing",
    "unauthorized",
)

_PTY_ENV = {"TERM": "dumb", "NO_COLOR": "1", "CI": "1"}


def terminate_process_tree(proc: Any, *, grace_s: float = 1.0) -> None:
    """Kill ``proc`` and its entire process tree (POSIX and Windows)."""
    pid = getattr(proc, "pid", None)
    if pid is None:
        return
    if isinstance(proc, subprocess.Popen):
        with contextlib.suppress(
            OSError, AttributeError, subprocess.SubprocessError
        ):
            if proc.poll() is not None:
                return
    if sys.platform == "win32":  # pragma: no cover - platform dependent
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                check=False,
            )
        with contextlib.suppress(OSError, AttributeError):
            proc.kill()
        return

    try:
        pgid = os.getpgid(pid)
    except (OSError, ProcessLookupError):
        pgid = pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        with contextlib.suppress(OSError, AttributeError):
            proc.terminate()
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        with contextlib.suppress(OSError, AttributeError):
            proc.kill()
    wait = getattr(proc, "wait", None)
    if callable(wait):
        with contextlib.suppress(
            OSError, AttributeError, subprocess.SubprocessError
        ):
            wait(timeout=1.0)


class HeadlessCliBackend:
    """Run locally authenticated coding CLIs headlessly via subprocess."""

    def __init__(
        self,
        *,
        prefixes: tuple[str, ...] = ("agent:", "cli:"),
        agent_commands: dict[str, tuple[str, ...]] | None = None,
        use_pty: bool | None = None,
    ) -> None:
        self.prefixes = prefixes
        self.agent_commands = dict(agent_commands or {})
        self.use_pty = use_pty

    def _split_target(self, target: str) -> str | None:
        for prefix in self.prefixes:
            if target.startswith(prefix):
                return target[len(prefix) :].strip() or None
        return None

    def can_handle(self, target: str) -> bool:
        name = self._split_target(target)
        if not name:
            return False
        return name in SUPPORTED_CLI_AGENTS or name in self.agent_commands

    def _resolve_binary(self, name: str) -> str | None:
        return shutil.which(name)

    def build_command(
        self, request: UnifiedRequest, binary_path: str | None
    ) -> list[str]:
        name = self._split_target(request.target) or request.target
        override = self.agent_commands.get(name)
        if override:
            return [*override, request.prompt]
        return [str(binary_path), "-p", request.prompt]

    def _should_use_pty(self, name: str) -> bool:
        if _pty is None:
            return False
        if self.use_pty is not None:
            return self.use_pty
        return name in HANG_PRONE_AGENTS

    def run(self, request: UnifiedRequest) -> Iterator[StreamEvent]:
        name = self._split_target(request.target)
        if not name:
            yield StreamEvent(
                kind="error",
                data=f"Unsupported target: {request.target}",
                metadata={"reason": "unsupported_target"},
            )
            return
        override = self.agent_commands.get(name)
        binary: str | None = None
        if override is None:
            binary = self._resolve_binary(name)
            if binary is None:
                yield StreamEvent(
                    kind="error",
                    data=f"Agent binary not found: {name}",
                    metadata={"reason": "binary_not_found"},
                )
                return

        cmd = self.build_command(request, binary)
        env = os.environ.copy()
        env.update(request.env)
        use_pty = self._should_use_pty(name)
        if use_pty:
            env.update(_PTY_ENV)

        cwd = str(request.cwd) if request.cwd else None
        master_fd: int | None = None
        slave_fd: int | None = None
        proc: Any = None
        try:
            if use_pty and sys.platform != "win32":
                master_fd, slave_fd = _pty.openpty()
                proc = subprocess.Popen(
                    cmd,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    env=env,
                    cwd=cwd,
                    start_new_session=True,
                    close_fds=True,
                )
                os.close(slave_fd)
                slave_fd = None
            else:
                kwargs: dict[str, Any] = {
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.STDOUT,
                    "env": env,
                    "cwd": cwd,
                }
                if sys.platform == "win32":  # pragma: no cover
                    kwargs["creationflags"] = (
                        subprocess.CREATE_NEW_PROCESS_GROUP
                    )
                else:
                    kwargs["start_new_session"] = True
                proc = subprocess.Popen(cmd, **kwargs)

            yield from self._stream_with_watchdogs(proc, request, master_fd)
        finally:
            if slave_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(slave_fd)
            if proc is not None:
                terminate_process_tree(proc)
            if master_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(master_fd)

    def _stream_with_watchdogs(
        self,
        proc: Any,
        request: UnifiedRequest,
        master_fd: int | None,
    ) -> Iterator[StreamEvent]:
        budget = request.budget
        start = time.monotonic()
        q: queue.Queue[str | None] = queue.Queue()

        def _reader() -> None:
            stream = proc.stdout
            try:
                if master_fd is not None:
                    buf = b""
                    while True:
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            q.put(line.decode("utf-8", errors="replace"))
                    if buf:
                        q.put(buf.decode("utf-8", errors="replace"))
                elif stream is not None:
                    for raw in iter(stream.readline, b""):
                        if isinstance(raw, bytes):
                            q.put(
                                raw.decode("utf-8", errors="replace").rstrip(
                                    "\r\n"
                                )
                            )
                        else:
                            q.put(str(raw).rstrip("\r\n"))
            finally:
                q.put(None)

        thread = threading.Thread(target=_reader, daemon=True)
        thread.start()

        first_byte_seen = False
        last_activity = start
        step_index = 0
        while True:
            now = time.monotonic()
            if now - start > budget.turn_timeout_s:
                terminate_process_tree(proc)
                yield StreamEvent(
                    kind="error",
                    data="turn_timeout",
                    step_index=step_index,
                    metadata={"reason": "turn_timeout"},
                )
                return
            if not first_byte_seen and now - start > budget.first_byte_timeout_s:
                terminate_process_tree(proc)
                yield StreamEvent(
                    kind="error",
                    data="first_byte_timeout",
                    step_index=step_index,
                    metadata={"reason": "first_byte_timeout"},
                )
                return
            if first_byte_seen and now - last_activity > budget.idle_timeout_s:
                terminate_process_tree(proc)
                yield StreamEvent(
                    kind="error",
                    data="idle_timeout",
                    step_index=step_index,
                    metadata={"reason": "idle_timeout"},
                )
                return
            try:
                line = q.get(timeout=0.1)
            except queue.Empty:
                continue
            if line is None:
                break
            first_byte_seen = True
            last_activity = time.monotonic()
            low = line.lower()
            if any(p in low for p in FAIL_FAST_PATTERNS):
                terminate_process_tree(proc)
                yield StreamEvent(
                    kind="error",
                    data=line,
                    step_index=step_index,
                    metadata={"reason": "auth_or_prompt_fail_fast"},
                )
                return
            parsed: dict[str, Any] | None = None
            if line.lstrip().startswith("{"):
                try:
                    candidate = json.loads(line)
                    if isinstance(candidate, dict):
                        parsed = candidate
                except (ValueError, TypeError):
                    parsed = None
            if parsed is not None:
                yield StreamEvent(
                    kind=str(
                        parsed.get("type") or parsed.get("kind") or "json"
                    ),
                    data=json.dumps(parsed, sort_keys=True),
                    step_index=step_index,
                    metadata={"parsed": True},
                )
            else:
                yield StreamEvent(
                    kind="text", data=line, step_index=step_index
                )
            step_index += 1

        thread.join(timeout=1.0)
        rc = proc.poll()
        if rc is None:
            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:  # pragma: no cover
                terminate_process_tree(proc)
                rc = proc.poll()
        if rc == 0:
            yield StreamEvent(
                kind="done",
                data="",
                step_index=step_index,
                metadata={"returncode": rc},
            )
        else:
            yield StreamEvent(
                kind="error",
                data=f"exit status {rc}",
                step_index=step_index,
                metadata={"reason": "nonzero_exit", "returncode": rc},
            )
