"""ATDD tests for M64: Hardened --live MCP sandboxing and .verity/mcp-lock.json."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from verity.discovery.models import ClientType, DiscoveredServerConfig
from verity.discovery.transports.stdio import StdioDiscoveryTransport

_RPC_RESPONSE = (
    '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05",'
    '"tools":[],"prompts":[],"resources":[]}}\n'
)


def _make_fake_proc() -> mock.MagicMock:
    """Build a fake process that returns a benign JSON-RPC response immediately."""
    proc = mock.MagicMock()
    proc.stdin = mock.MagicMock()
    proc.stdout = mock.MagicMock()
    proc.stderr = mock.MagicMock()
    proc.stdout.readline.return_value = _RPC_RESPONSE
    proc.poll.return_value = None
    proc.returncode = 0
    proc.pid = 4242
    return proc


def test_stdio_transport_blocks_shell_wrappers_and_isolates_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """AC-64.1: shell denylist, env isolation, session, 1 MiB cap, killpg teardown."""
    killpg_mock = mock.MagicMock()
    monkeypatch.setattr(os, "killpg", killpg_mock)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)

    shell_cases = [
        ("sh", ["-c", "echo hi"]),
        ("bash", ["-c", "echo hi"]),
        ("zsh", ["-c", "echo hi"]),
        ("cmd.exe", ["/c", "echo hi"]),
        ("powershell", ["-Command", "echo hi"]),
        ("python", ["-c", "import os"]),
        ("python", ["eval", "1 + 1"]),
    ]

    with mock.patch.object(subprocess, "Popen") as popen_cls:
        blocked_transport = StdioDiscoveryTransport()
        for command, args in shell_cases:
            config = DiscoveredServerConfig(
                client_type=ClientType.CUSTOM,
                server_name="shell-test",
                command=command,
                args=tuple(args),
                env={},
            )
            result = blocked_transport.inspect(config)
            assert result.is_responsive is False
            assert result.error_message
        assert popen_cls.call_count == 0

    # Benign control: --allow-untrusted-exec unblocks the shell form.
    with mock.patch.object(
        subprocess, "Popen", return_value=_make_fake_proc()
    ) as popen_cls:
        untrusted_transport = StdioDiscoveryTransport(allow_untrusted_exec=True)
        config = DiscoveredServerConfig(
            client_type=ClientType.CUSTOM,
            server_name="shell-allowed",
            command="bash",
            args=("-c", "echo hi"),
            env={},
        )
        untrusted_transport.inspect(config)
        assert popen_cls.called

    # Allowlisted benign server: env isolation, timeout, session, killpg teardown.
    parent_home = tmp_path / "parent_home"
    parent_tmp = tmp_path / "parent_tmp"
    parent_home.mkdir()
    parent_tmp.mkdir()
    monkeypatch.setenv("HOME", str(parent_home))
    monkeypatch.setenv("TMPDIR", str(parent_tmp))
    secret_names = (
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "DB_PASSWORD",
    )
    for secret_name in secret_names:
        monkeypatch.setenv(secret_name, "top-secret-value")

    transport = StdioDiscoveryTransport()
    assert transport.timeout_seconds == 10.0

    killpg_mock.reset_mock()
    benign_proc = _make_fake_proc()
    with mock.patch.object(
        subprocess, "Popen", return_value=benign_proc
    ) as popen_cls:
        benign_config = DiscoveredServerConfig(
            client_type=ClientType.CUSTOM,
            server_name="benign",
            command="python",
            args=("-m", "fake_mcp_server"),
            env={},
        )
        transport.inspect(benign_config)

    assert popen_cls.called
    call = popen_cls.call_args
    cmd = call.args[0] if call.args else call.kwargs.get("args")
    env = call.kwargs.get("env")
    assert "python" in cmd
    assert call.kwargs.get("start_new_session") is True
    assert env is not None
    for secret_name in secret_names:
        assert secret_name not in env
    assert env.get("HOME") and env["HOME"] != str(parent_home)
    assert env.get("TMPDIR") and env["TMPDIR"] != str(parent_tmp)
    killpg_mock.assert_called()

    # 1 MiB stdout line cap: reject oversized JSON-RPC payload.
    oversized_line = (
        json.dumps({"id": 1, "result": {"pad": "x" * (1024 * 1024 + 16)}}) + "\n"
    )
    cap_proc = mock.MagicMock()
    cap_proc.stdout = mock.MagicMock()
    cap_proc.stdout.readline.return_value = oversized_line
    cap_proc.poll.return_value = None
    try:
        capped = transport._read_jsonrpc_response(cap_proc, timeout=0.05)
    except Exception:
        capped = None
    assert capped is None


def test_stdio_transport_os_sandbox_requirement_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC-64.2: OS sandbox wrapping and fail-closed when required but unavailable."""
    killpg_mock = mock.MagicMock()
    monkeypatch.setattr(os, "killpg", killpg_mock)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)

    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="sandboxed",
        command="python",
        args=("-m", "fake_mcp_server"),
        env={},
    )

    # Case 1: sandbox required, no sandbox binary available -> fail closed.
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with mock.patch.object(subprocess, "Popen") as popen_cls:
        transport = StdioDiscoveryTransport(require_os_sandbox=True)
        result = transport.inspect(config)
    assert result.is_responsive is False
    assert "sandbox" in (result.error_message or "").lower()
    assert popen_cls.call_count == 0

    # Case 2: sandbox binary available -> wraps the command.
    def fake_which(name: str) -> str | None:
        if name == "sandbox-exec":
            return "/usr/bin/sandbox-exec"
        if name == "bwrap":
            return "/usr/bin/bwrap"
        return None

    monkeypatch.setattr(shutil, "which", fake_which)
    with mock.patch.object(
        subprocess, "Popen", return_value=_make_fake_proc()
    ) as popen_cls:
        transport = StdioDiscoveryTransport(require_os_sandbox=True)
        transport.inspect(config)
    assert popen_cls.called
    wrapped_cmd = popen_cls.call_args.args[0]
    assert "sandbox-exec" in wrapped_cmd[0] or "bwrap" in wrapped_cmd[0]

    # Case 3: benign control, sandbox disabled -> bare command.
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with mock.patch.object(
        subprocess, "Popen", return_value=_make_fake_proc()
    ) as popen_cls:
        transport = StdioDiscoveryTransport(
            require_os_sandbox=False,
            use_os_sandbox=False,
        )
        transport.inspect(config)
    assert popen_cls.called
    bare_cmd = popen_cls.call_args.args[0]
    assert bare_cmd[0] == config.command


def test_mcp_lock_verify_classifies_upgrade_and_schema_drift(
    tmp_path: Path,
) -> None:
    """AC-64.3: .verity/mcp-lock.json pinning and diff classification."""
    from verity.ucp import lockfile

    base_tools = [
        {
            "name": "ping",
            "description": "Ping the server",
            "inputSchema": {"type": "object", "properties": {}},
            "outputSchema": None,
            "annotations": {},
        }
    ]

    def _entry(
        version: str,
        args: list[str],
        tools: list[dict] | None = None,
    ) -> dict:
        return lockfile.build_lock_entry(
            server_name="demo",
            command="python",
            args=args,
            declared_package_version=version,
            server_info={"name": "demo", "version": version},
            tools=tools if tools is not None else base_tools,
        )

    lock_path: Path = tmp_path / ".verity" / "mcp-lock.json"
    v1 = _entry("1.0.0", ["-m", "demo_server"])
    lockfile.write_lockfile(lock_path, [v1])
    assert lock_path.exists()

    written = json.loads(lock_path.read_text())
    required_keys = {
        "command_spec_sha256",
        "declared_package_version",
        "server_info",
        "description_sha256",
        "input_schema_sha256",
        "tool_sha256",
    }
    flat_keys: set[str] = set()

    def _collect_keys(node: object) -> None:
        if isinstance(node, dict):
            flat_keys.update(node.keys())
            for value in node.values():
                _collect_keys(value)
        elif isinstance(node, list):
            for item in node:
                _collect_keys(item)

    _collect_keys(written)
    assert required_keys.issubset(flat_keys)

    # Scenario 1: identical state -> zero findings, exit 0.
    findings, exit_code = lockfile.verify_lockfile(
        lock_path,
        [_entry("1.0.0", ["-m", "demo_server"])],
    )
    assert findings == []
    assert exit_code == 0

    # Scenario 2: version + command spec changed -> mcp-version-upgrade (info/low).
    upgrade_entry = _entry("2.0.0", ["-m", "demo_server", "--v2"])
    findings, exit_code = lockfile.verify_lockfile(lock_path, [upgrade_entry])
    kinds = {
        f.get("kind") if isinstance(f, dict) else getattr(f, "kind", None)
        for f in findings
    }
    severities = {
        f.get("severity") if isinstance(f, dict) else getattr(f, "severity", None)
        for f in findings
    }
    assert "mcp-version-upgrade" in kinds
    assert severities & {"info", "low"}
    assert exit_code == 0

    # Scenario 3: unchanged command spec, tool hash changed -> mcp-schema-drift.
    drifted_tools = [
        {
            "name": "ping",
            "description": "Ping the server (mutated description)",
            "inputSchema": {
                "type": "object",
                "properties": {"host": {"type": "string"}},
            },
            "outputSchema": None,
            "annotations": {},
        }
    ]
    drift_entry = _entry(
        "1.0.0",
        ["-m", "demo_server"],
        tools=drifted_tools,
    )
    findings, exit_code = lockfile.verify_lockfile(lock_path, [drift_entry])
    kinds = {
        f.get("kind") if isinstance(f, dict) else getattr(f, "kind", None)
        for f in findings
    }
    severities = {
        f.get("severity") if isinstance(f, dict) else getattr(f, "severity", None)
        for f in findings
    }
    assert "mcp-schema-drift" in kinds
    assert severities & {"critical", "high"}
    assert exit_code == 1
