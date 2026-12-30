"""ATDD specs for AC-100.1 MCP token parity and AC-100.2 doctor handshake."""

from __future__ import annotations

import contextlib
import json
import stat
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from verity.mcp_server import manage
from verity.mcp_server.server import (
    VerityDiscoveryMcpServer,
    create_http_sse_server,
)
from verity.onboarding.doctor import (
    collect_doctor_report,
    format_doctor_report_text,
    run_doctor,
)


def _isolate_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    config_home = tmp_path / ".config"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.delenv("VERITY_MCP_TOKEN", raising=False)
    monkeypatch.delenv("VERITY_MCP_AUTH_TOKEN", raising=False)
    return config_home / "verity" / "mcp_token"


def _patch_manage_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    cfg_path = tmp_path / ".gemini" / "antigravity" / "mcp_config.json"
    monkeypatch.setattr(manage, "DEFAULT_ANTIGRAVITY_MCP_CONFIG", cfg_path)
    monkeypatch.setattr(manage, "DEFAULT_CLI_MCP_CONFIG", tmp_path / "cli_config.json")
    monkeypatch.setattr(
        manage, "DEFAULT_CLAUDE_MCP_CONFIG", tmp_path / "claude_config.json"
    )
    monkeypatch.setattr(manage, "DEFAULT_CURSOR_MCP_CONFIG", tmp_path / "cursor.json")
    monkeypatch.setattr(manage, "is_mcp_server_running", lambda *a, **k: False)
    return cfg_path


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _rpc(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params or {},
    }


def _post_status(port: int, body: dict[str, Any], authorization: str | None) -> int:
    headers = {"Content-Type": "application/json"}
    if authorization is not None:
        headers["Authorization"] = authorization
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


@pytest.fixture(scope="module")
def _server_context() -> Any:
    from verity.mcp_server.bootstrap import initialize_server_context

    return initialize_server_context()


@pytest.fixture
def _make_server(_server_context: Any):
    def _factory() -> VerityDiscoveryMcpServer:
        return VerityDiscoveryMcpServer(_server_context)

    return _factory


@contextlib.contextmanager
def _running_server(
    server: VerityDiscoveryMcpServer, **kwargs: Any
) -> Iterator[tuple[Any, int]]:
    httpd = create_http_sse_server(
        host="127.0.0.1", port=0, server=server, **kwargs
    )
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, port
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_register_and_server_token_parity(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    _make_server: Any,
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    cfg_path = _patch_manage_paths(monkeypatch, tmp_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)

    assert manage.register_mcp_config(transport="sse") is True

    assert token_path.is_file()
    assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
    persisted_token = token_path.read_text(encoding="utf-8").strip()
    assert persisted_token

    config = json.loads(cfg_path.read_text(encoding="utf-8"))
    entry = config["mcpServers"]["verity-mcp-auditor"]
    assert entry.get("headers", {}).get("Authorization") == (
        f"Bearer {persisted_token}"
    )

    server = _make_server()
    with _running_server(server) as (httpd, port):
        assert getattr(httpd, "auth_token", None) == persisted_token
        assert (
            _post_status(port, _rpc("initialize"), f"Bearer {persisted_token}")
            == 200
        )
        assert _post_status(port, _rpc("initialize"), "Bearer wrong") == 401
        assert _post_status(port, _rpc("initialize"), None) == 401


def test_stdio_registration_needs_no_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    cfg_path = _patch_manage_paths(monkeypatch, tmp_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)

    assert manage.register_mcp_config() is True

    config = json.loads(cfg_path.read_text(encoding="utf-8"))
    entry = config["mcpServers"]["verity-mcp-auditor"]
    assert "command" in entry and "args" in entry
    assert "headers" not in entry
    serialized = json.dumps(entry)
    assert "http://" not in serialized and "https://" not in serialized
    assert not token_path.exists()


def test_token_resolution_precedence(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    _make_server: Any,
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("file-token\n", encoding="utf-8")
    token_path.chmod(0o600)

    server = _make_server()

    with _running_server(server) as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "file-token"

    monkeypatch.setenv("VERITY_MCP_TOKEN", "env-token")
    with _running_server(server) as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "env-token"

    monkeypatch.delenv("VERITY_MCP_TOKEN")
    monkeypatch.setenv("VERITY_MCP_AUTH_TOKEN", "auth-env-token")
    with _running_server(server) as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "auth-env-token"

    monkeypatch.setenv("VERITY_MCP_TOKEN", "env-token")
    with _running_server(server, auth_token="explicit-token") as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "explicit-token"


def test_token_file_auto_created_with_0600(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    _make_server: Any,
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    assert not token_path.exists()

    server = _make_server()
    with _running_server(server) as (httpd, _):
        token = getattr(httpd, "auth_token", None)
        assert token

    assert token_path.is_file()
    assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
    assert token_path.read_text(encoding="utf-8").strip() == token


_HANDSHAKE_KEYS = ("auth_handshake", "mcp_auth_handshake", "handshake", "auth_check")


def _find_handshake_section(report: dict[str, Any]) -> dict[str, Any] | None:
    for key in _HANDSHAKE_KEYS:
        section = report.get(key)
        if isinstance(section, dict):
            return section
    spawn = report.get("spawnability")
    if isinstance(spawn, dict):
        verity_mcp = spawn.get("verity_mcp")
        if isinstance(verity_mcp, dict):
            for key in ("handshake", "auth_handshake", "auth"):
                section = verity_mcp.get(key)
                if isinstance(section, dict):
                    return section
    return None


def _handshake_ok(section: dict[str, Any] | None) -> bool | None:
    if section is None:
        return None
    for key in ("ok", "passed", "valid"):
        if key in section:
            return bool(section[key])
    status = section.get("status")
    if isinstance(status, str):
        return status.lower() in ("pass", "ok", "healthy")
    return None


def _section_text(section: dict[str, Any]) -> str:
    return " ".join(str(value) for value in section.values()).lower()


def test_doctor_flags_mcp_token_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("persisted-token\n", encoding="utf-8")
    token_path.chmod(0o600)
    _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "verity-mcp-auditor": {
                    "url": "http://127.0.0.1:8765/mcp",
                    "headers": {"Authorization": "Bearer stale-token"},
                }
            }
        },
    )

    report = collect_doctor_report(cwd=tmp_path)
    section = _find_handshake_section(report)
    assert section is not None
    assert _handshake_ok(section) is False
    text = _section_text(section)
    assert any(
        token in text
        for token in ("token", "bearer", "authorization", "header")
    )

    rendered = format_doctor_report_text(report).lower()
    assert any(
        token in rendered
        for token in ("auth", "handshake", "token", "bearer")
    )


def test_doctor_benign_stdio_config_no_auth_warnings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolate_home(monkeypatch, tmp_path)
    _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "verity-mcp-auditor": {
                    "command": sys.executable,
                    "args": ["-m", "verity.mcp_server.server"],
                }
            }
        },
    )

    report = collect_doctor_report(cwd=tmp_path)
    section = _find_handshake_section(report)
    if section is not None:
        assert _handshake_ok(section) is not False


def test_doctor_benign_matching_bearer_config_no_warnings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("persisted-token\n", encoding="utf-8")
    token_path.chmod(0o600)
    _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "verity-mcp-auditor": {
                    "url": "http://127.0.0.1:8765/mcp",
                    "headers": {"Authorization": "Bearer persisted-token"},
                }
            }
        },
    )

    report = collect_doctor_report(cwd=tmp_path)
    section = _find_handshake_section(report)
    if section is not None:
        assert _handshake_ok(section) is not False


def test_doctor_json_report_flags_token_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("persisted-token\n", encoding="utf-8")
    token_path.chmod(0o600)
    _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "verity-mcp-auditor": {
                    "url": "http://127.0.0.1:8765/mcp",
                    "headers": {"Authorization": "Bearer stale-token"},
                }
            }
        },
    )

    exit_code = run_doctor(output_format="json", cwd=tmp_path)
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    section = _find_handshake_section(payload)
    assert section is not None
    assert _handshake_ok(section) is False


def test_whitespace_explicit_token_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    _make_server: Any,
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    monkeypatch.setenv("VERITY_MCP_TOKEN", "env-token")

    server = _make_server()
    with _running_server(server, auth_token="   \t\n") as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "env-token"

    monkeypatch.delenv("VERITY_MCP_TOKEN", raising=False)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("file-token\n", encoding="utf-8")
    token_path.chmod(0o600)

    with _running_server(server, auth_token="   \t\n") as (httpd, _):
        assert getattr(httpd, "auth_token", None) == "file-token"

    token_path.unlink()
    with _running_server(server, auth_token="   \t\n") as (httpd, _):
        generated = getattr(httpd, "auth_token", None)
        assert generated
        assert generated.strip() != ""
        assert generated != "   \t\n"

    assert token_path.is_file()
    assert stat.S_IMODE(token_path.stat().st_mode) == 0o600


def test_symlinked_token_file_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token_path = _isolate_home(monkeypatch, tmp_path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "attacker_token"
    target.write_text("attacker-token\n", encoding="utf-8")
    token_path.symlink_to(target)

    assert token_path.is_symlink()

    from verity.mcp_server import auth as auth_mod

    with pytest.raises(PermissionError):
        auth_mod.resolve_mcp_auth_token(create_if_missing=False)

    with pytest.raises(PermissionError):
        auth_mod.resolve_mcp_auth_token(create_if_missing=True)

    monkeypatch.setattr(auth_mod, "_read_token_file", lambda _path: "")
    with pytest.raises(PermissionError):
        auth_mod.resolve_mcp_auth_token(create_if_missing=True)

    assert token_path.is_symlink()
    assert target.read_text(encoding="utf-8").strip() == "attacker-token"
