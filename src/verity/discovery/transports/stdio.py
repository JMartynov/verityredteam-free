"""Sandboxed Stdio Transport for dynamic MCP server capability discovery."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from verity.discovery.models import DiscoveredServerConfig, LiveServerCapability
from verity.discovery.transports.base import BaseDiscoveryTransport

logger = logging.getLogger("verity.discovery.transports.stdio")


_SHELL_DENYLIST = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "osascript",
    }
)
_SHELL_FLAG_DENYLIST = frozenset({"-c", "/c", "-command", "eval"})
_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "PYTHONUTF8",
        "NODE_NO_WARNINGS",
        "SYSTEMROOT",
    }
)
_SECRET_ENV_KEY_MARKERS = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "token",
    "credential",
)


class StdioDiscoveryTransport(BaseDiscoveryTransport):
    """Safely spawns child process with sanitized environment to inspect JSON-RPC capabilities."""

    def __init__(
        self,
        timeout_seconds: float = 10.0,
        strip_secrets: bool = True,
        identify_as: str = "VerityDiscovery",
        allow_untrusted_exec: bool = False,
        require_os_sandbox: bool = False,
        use_os_sandbox: bool = True,
        max_line_bytes: int = 1024 * 1024,
    ) -> None:
        super().__init__(timeout_seconds=timeout_seconds)
        self.strip_secrets = strip_secrets
        self.identify_as = identify_as or "VerityDiscovery"
        self.allow_untrusted_exec = allow_untrusted_exec
        self.require_os_sandbox = require_os_sandbox
        self.use_os_sandbox = use_os_sandbox
        self.max_line_bytes = max_line_bytes
        self._stdout_buffers: dict[int, bytearray] = {}

    def _blocked_shell_reason(
        self, config: DiscoveredServerConfig
    ) -> str | None:
        """Return a reason when the command looks like a denylisted shell wrapper."""
        command = (config.command or "").strip()
        if not command:
            return None
        basename = os.path.basename(command).lower()
        if basename in _SHELL_DENYLIST:
            return f"Blocked shell wrapper command '{command}'."
        for arg in config.args:
            token = str(arg).strip().lower()
            if token in _SHELL_FLAG_DENYLIST:
                return (
                    f"Blocked shell wrapper argument '{arg}' for "
                    f"'{command}'."
                )
        return None

    def _resolve_sandbox(self) -> tuple[str, str] | None:
        """Return ``(name, path)`` of an available OS sandbox binary, if any."""
        candidates = ["sandbox-exec", "bwrap"]
        if sys.platform.startswith("linux"):
            candidates = ["bwrap", "sandbox-exec"]
        for name in candidates:
            path = shutil.which(name)
            if path:
                return name, path
        return None

    @staticmethod
    def _wrap_sandbox(name: str, path: str, cmd: list[str]) -> list[str]:
        """Wrap ``cmd`` in the requested OS sandbox invocation."""
        if name == "sandbox-exec":
            profile = "(version 1)(allow default)(deny network*)"
            return [path, "-p", profile, *cmd]
        tmp_root = Path("/tmp").resolve()
        extra_binds: list[str] = []
        seen_bind_parents: set[Path] = set()
        seen_ro_binds: set[Path] = set()

        for token in cmd:
            text = str(token)
            if not text.startswith("/"):
                continue
            try:
                resolved = Path(text).resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(tmp_root):
                continue
            parent = resolved.parent
            if (
                parent != tmp_root
                and parent.is_relative_to(tmp_root)
                and parent.is_dir()
            ):
                if parent not in seen_bind_parents:
                    seen_bind_parents.add(parent)
                    extra_binds.extend(
                        ["--bind", str(parent), str(parent)]
                    )
            elif (
                parent == tmp_root
                and resolved.exists()
                and resolved not in seen_ro_binds
            ):
                seen_ro_binds.add(resolved)
                extra_binds.extend(
                    ["--ro-bind", str(resolved), str(resolved)]
                )

        return [
            path,
            "--unshare-net",
            "--unshare-ipc",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            *extra_binds,
            "--die-with-parent",
            "--",
            *cmd,
        ]

    @staticmethod
    def _terminate_process_group(proc: Any) -> None:
        """Best-effort teardown of ``proc`` and its entire process group."""
        pid = getattr(proc, "pid", None)
        if pid is not None:
            with contextlib.suppress(
                ProcessLookupError, PermissionError, OSError
            ):
                os.killpg(os.getpgid(pid), signal.SIGTERM)
        with contextlib.suppress(Exception):
            proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=0.5)
        if pid is not None:
            with contextlib.suppress(
                ProcessLookupError, PermissionError, OSError
            ):
                os.killpg(os.getpgid(pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.kill()

    def _sanitize_env(
        self,
        custom_env: dict[str, str],
        isolated_root: Path | None = None,
    ) -> dict[str, str]:
        """Create minimal, safe environment for child process without leaking parent credentials."""
        sanitized = {
            k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS
        }
        if isolated_root is not None:
            home_dir = isolated_root / "home"
            tmp_dir = isolated_root / "tmp"
            home_dir.mkdir(parents=True, exist_ok=True)
            tmp_dir.mkdir(parents=True, exist_ok=True)
            sanitized["HOME"] = str(home_dir)
            sanitized["TMPDIR"] = str(tmp_dir)
            sanitized["TMP"] = str(tmp_dir)
            sanitized["TEMP"] = str(tmp_dir)
        for k, v in custom_env.items():
            if self.strip_secrets and any(
                marker in k.lower() for marker in _SECRET_ENV_KEY_MARKERS
            ):
                continue
            sanitized[k] = v
        return sanitized

    def inspect(self, config: DiscoveredServerConfig) -> LiveServerCapability:
        """Execute JSON-RPC 2.0 handshake over non-interactive stdin/stdout."""
        if not config.command:
            return LiveServerCapability(
                server_name=config.server_name,
                is_responsive=False,
                error_message="Missing execution command in configuration",
            )

        blocked_reason = self._blocked_shell_reason(config)
        if blocked_reason and not self.allow_untrusted_exec:
            return LiveServerCapability(
                server_name=config.server_name,
                is_responsive=False,
                error_message=blocked_reason,
            )

        base_cmd = [config.command, *config.args]
        cmd = base_cmd
        if self.require_os_sandbox or self.use_os_sandbox:
            sandbox = self._resolve_sandbox()
            if sandbox is None:
                if self.require_os_sandbox:
                    return LiveServerCapability(
                        server_name=config.server_name,
                        is_responsive=False,
                        error_message=(
                            "OS sandbox required but no sandbox binary "
                            "(sandbox-exec/bwrap) is available."
                        ),
                    )
            else:
                cmd = self._wrap_sandbox(sandbox[0], sandbox[1], base_cmd)

        start_time = time.perf_counter()

        proc = None
        isolated_dir = tempfile.TemporaryDirectory(prefix="verity-stdio-")
        isolated_root = Path(isolated_dir.name)
        env = self._sanitize_env(config.env, isolated_root)
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                bufsize=0,
                start_new_session=True,
            )

            # 1. Send 'initialize' request
            init_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": self.identify_as, "version": "1.0.0"},
                },
            }
            if proc.stdin:
                proc.stdin.write(json.dumps(init_req) + "\n")
                proc.stdin.flush()

            # Read initialize response
            init_resp = self._read_jsonrpc_response(proc, timeout=self.timeout_seconds / 2)
            if init_resp is None and proc.poll() is not None:
                elapsed = (time.perf_counter() - start_time) * 1000.0
                return LiveServerCapability(
                    server_name=config.server_name,
                    is_responsive=False,
                    error_message=(
                        f"Server process exited with code {proc.returncode}"
                    ),
                    response_time_ms=elapsed,
                )
            protocol_v = "2024-11-05"
            server_info: dict[str, Any] = {}
            if init_resp and "result" in init_resp:
                init_result = init_resp.get("result")
                if isinstance(init_result, dict):
                    protocol_v = (
                        init_result.get("protocolVersion", protocol_v)
                        or protocol_v
                    )
                    raw_server_info = init_result.get("serverInfo")
                    if isinstance(raw_server_info, dict):
                        server_info = dict(raw_server_info)

            # Send initialized notification
            if proc.stdin:
                proc.stdin.write(
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                )
                proc.stdin.flush()

            # 2. Query 'tools/list'
            tools: list[dict[str, Any]] = []
            if proc.stdin:
                proc.stdin.write(
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                    + "\n"
                )
                proc.stdin.flush()
            tools_resp = self._read_jsonrpc_response(proc, timeout=self.timeout_seconds / 2)
            if tools_resp and "result" in tools_resp:
                tools = tools_resp["result"].get("tools", [])

            # 3. Query 'prompts/list'
            prompts: list[dict[str, Any]] = []
            if proc.stdin:
                proc.stdin.write(
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}})
                    + "\n"
                )
                proc.stdin.flush()
            prompts_resp = self._read_jsonrpc_response(proc, timeout=self.timeout_seconds / 4)
            if prompts_resp and "result" in prompts_resp:
                prompts = prompts_resp["result"].get("prompts", [])

            # 4. Query 'resources/list'
            resources: list[dict[str, Any]] = []
            if proc.stdin:
                proc.stdin.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}}
                    )
                    + "\n"
                )
                proc.stdin.flush()
            resources_resp = self._read_jsonrpc_response(proc, timeout=self.timeout_seconds / 4)
            if resources_resp and "result" in resources_resp:
                resources = resources_resp["result"].get("resources", [])

            elapsed = (time.perf_counter() - start_time) * 1000.0
            return LiveServerCapability(
                server_name=config.server_name,
                protocol_version=protocol_v,
                server_info=server_info,
                tools=tuple(tools),
                prompts=tuple(prompts),
                resources=tuple(resources),
                is_responsive=True,
                response_time_ms=elapsed,
            )

        except Exception as exc:
            elapsed = (time.perf_counter() - start_time) * 1000.0
            logger.debug("Dynamic inspection failed for %s: %s", config.server_name, exc)
            return LiveServerCapability(
                server_name=config.server_name,
                is_responsive=False,
                error_message=str(exc),
                response_time_ms=elapsed,
            )
        finally:
            if proc is not None:
                self._stdout_buffers.pop(id(proc), None)
                self._terminate_process_group(proc)
            isolated_dir.cleanup()

    def _read_jsonrpc_response(
        self, proc: subprocess.Popen, timeout: float
    ) -> dict[str, Any] | None:
        """Read a single JSON-RPC message with incremental timeout and byte cap."""
        if not proc.stdout:
            return None
        deadline = time.monotonic() + timeout
        buf = self._stdout_buffers.setdefault(id(proc), bytearray())

        def _consume_buffered_line() -> tuple[dict[str, Any] | None, bool]:
            """Consume complete lines from ``buf``; return ``(msg, oversized)``."""
            while True:
                nl_idx = buf.find(b"\n")
                cr_idx = buf.find(b"\r")
                if nl_idx == -1 and cr_idx == -1:
                    if len(buf) > self.max_line_bytes:
                        logger.warning(
                            "Rejecting oversized JSON-RPC line (> %d bytes)",
                            self.max_line_bytes,
                        )
                        buf.clear()
                        return None, True
                    return None, False
                if nl_idx == -1:
                    end_idx = cr_idx
                elif cr_idx == -1:
                    end_idx = nl_idx
                else:
                    end_idx = min(nl_idx, cr_idx)
                raw_line = bytes(buf[:end_idx])
                consume = end_idx + 1
                if (
                    buf[end_idx : end_idx + 1] == b"\r"
                    and end_idx + 1 < len(buf)
                    and buf[end_idx + 1 : end_idx + 2] == b"\n"
                ):
                    consume += 1
                del buf[:consume]
                if len(raw_line) > self.max_line_bytes:
                    logger.warning(
                        "Rejecting oversized JSON-RPC line (> %d bytes)",
                        self.max_line_bytes,
                    )
                    return None, True
                line_str = raw_line.decode("utf-8", errors="replace").strip()
                if line_str.startswith("{") and line_str.endswith("}"):
                    try:
                        return json.loads(line_str), False
                    except json.JSONDecodeError:
                        continue

        if sys.platform != "win32":
            fd: int | None = None
            try:
                fd = proc.stdout.fileno()
            except (AttributeError, OSError, ValueError):
                fd = None
            if fd is not None:
                sel = selectors.DefaultSelector()
                try:
                    sel.register(fd, selectors.EVENT_READ)
                    while True:
                        msg, oversized = _consume_buffered_line()
                        if oversized:
                            return None
                        if msg is not None:
                            return msg
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return None
                        try:
                            events = sel.select(timeout=min(remaining, 0.1))
                        except (BlockingIOError, InterruptedError):
                            continue
                        if not events:
                            if proc.poll() is not None:
                                return None
                            continue
                        try:
                            chunk = os.read(fd, 4096)
                        except (BlockingIOError, InterruptedError):
                            continue
                        if not chunk:
                            return None
                        buf.extend(chunk)
                except (OSError, ValueError):
                    return None
                finally:
                    sel.close()
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if line:
                if len(line.encode("utf-8")) > self.max_line_bytes:
                    logger.warning(
                        "Rejecting oversized JSON-RPC line (> %d bytes)",
                        self.max_line_bytes,
                    )
                    return None
                line_str = line.strip()
                if line_str.startswith("{") and line_str.endswith("}"):
                    try:
                        return json.loads(line_str)
                    except json.JSONDecodeError:
                        pass
            elif proc.poll() is not None:
                break
            time.sleep(0.05)
        return None
