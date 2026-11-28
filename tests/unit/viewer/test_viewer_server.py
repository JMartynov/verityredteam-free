"""ATDD tests for the M47 verity view loopback server.

Covers AC-47.1 (loopback binding + CLI flags), AC-47.2 (security gate, CSP,
session tokens), AC-47.3 (artifact indexing, pagination, secret scrubbing),
and AC-47.5 (activity log buffer + SSE events).
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import re
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Protocol

import pytest

import verity.cli

HTTP_OK = 200
HTTP_FORBIDDEN = 403

SECRET_TOKEN = "sk-proj-1234567890abcdefghijklmnop"
DSN_PASSWORD = "supersecret"
PEM_BODY = "MIIEowIBAAKCAQEAsecretkeybody12345"

TERMINAL_LINE_PATTERN = re.compile(r"^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\] [A-Z0-9_-]+ ")


class _ViewerServer(Protocol):
    """Structural subset of the viewer server used by these tests."""

    session_token: str
    server_address: tuple[str, int]

    def serve_forever(self) -> None: ...

    def shutdown(self) -> None: ...

    def server_close(self) -> None: ...


def _expect_raises(exc_type: type[BaseException], func: Callable[[], object]) -> None:
    """Fail unless ``func`` raises ``exc_type``."""
    try:
        func()
    except exc_type:
        return
    pytest.fail(f"Expected {exc_type.__name__} to be raised.")


@contextlib.contextmanager
def _running_server(
    artifact_paths: list[Path],
    workspace_root: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    strict_port: bool = False,
    strict_auth: bool = False,
    read_only: bool = False,
    activity_stream: io.StringIO | None = None,
    registry: object | None = None,
) -> Iterator[_ViewerServer]:
    """Start a viewer server on a daemon thread and tear it down cleanly."""
    from verity.viewer.server import create_viewer_server

    extra: dict[str, object] = {}
    if activity_stream is not None:
        extra["activity_stream"] = activity_stream
    if registry is not None:
        extra["registry"] = registry

    server: _ViewerServer = create_viewer_server(
        host=host,
        port=port,
        strict_port=strict_port,
        strict_auth=strict_auth,
        read_only=read_only,
        artifact_paths=artifact_paths,
        workspace_root=workspace_root,
        **extra,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Issue a single HTTP request against the local viewer server."""
    payload = body.encode("utf-8") if isinstance(body, str) else body
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=payload, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), data
    finally:
        connection.close()


def _header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup."""
    lowered = {key.lower(): value for key, value in headers.items()}
    return lowered.get(name.lower(), "")


def test_loopback_binding_and_cli_flags(tmp_path: Path) -> None:
    """AC-47.1: loopback-only binding, ephemeral fallback, browser gating."""
    parser = verity.cli.build_parser()

    accepted_argv = [
        ["view"],
        [
            "view",
            str(tmp_path),
            "--host",
            "127.0.0.1",
            "--port",
            "8766",
            "--strict-port",
            "--no-watch",
            "--read-only",
            "--strict-auth",
            "--no-open",
            "--allow-live-scan",
        ],
        ["view", "--watch"],
        ["scan", "--view"],
        ["test", "--demo", "--view"],
    ]
    for argv in accepted_argv:
        assert parser.parse_args(argv) is not None

    code = 0
    try:
        code = verity.cli.main(["view", "--host", "0.0.0.0", "--no-open"])
    except SystemExit as exc:  # pragma: no cover - argparse-style failure path
        code = int(exc.code or 0)
    assert code == 2

    from verity.viewer.server import create_viewer_server, should_open_browser

    _expect_raises(
        ValueError,
        lambda: create_viewer_server(
            host="0.0.0.0",
            port=0,
            artifact_paths=[tmp_path],
            workspace_root=tmp_path,
        ),
    )

    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy_port = int(blocker.getsockname()[1])

        fallback = create_viewer_server(
            host="127.0.0.1",
            port=busy_port,
            strict_port=False,
            artifact_paths=[tmp_path],
            workspace_root=tmp_path,
        )
        try:
            assert fallback.server_address[1] != busy_port
            assert int(fallback.server_address[1]) > 0
        finally:
            fallback.server_close()

        _expect_raises(
            OSError,
            lambda: create_viewer_server(
                host="127.0.0.1",
                port=busy_port,
                strict_port=True,
                artifact_paths=[tmp_path],
                workspace_root=tmp_path,
            ),
        )
    finally:
        blocker.close()

    assert should_open_browser(no_open=True, env={}) is False
    assert should_open_browser(no_open=False, env={"CI": "true"}) is False
    assert should_open_browser(no_open=False, env={"VERITY_NO_BROWSER": "1"}) is False
    assert should_open_browser(no_open=False, env={}) is True


def test_security_gate_csp_and_tokens(tmp_path: Path) -> None:
    """AC-47.2: Host/Origin/Sec-Fetch-Site gate, CSP, tokens, read-only lock."""
    with _running_server(
        artifact_paths=[tmp_path], workspace_root=tmp_path
    ) as server:
        assert isinstance(server.session_token, str)
        assert len(server.session_token) >= 32
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"
        token = server.session_token

        status, headers, body = _request(
            port, "GET", "/", headers={"Host": host_header}
        )
        assert status == HTTP_OK
        assert "text/html" in _header(headers, "Content-Type")
        assert body

        csp = _header(headers, "Content-Security-Policy")
        assert "default-src 'none'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "'unsafe-inline'" not in csp
        assert _header(headers, "X-Content-Type-Options") == "nosniff"
        assert _header(headers, "Referrer-Policy") == "no-referrer"

        status, _, _ = _request(
            port, "GET", "/api/v1/health", headers={"Host": "evil.attacker.com"}
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "GET",
            "/api/v1/health",
            headers={"Host": host_header, "Sec-Fetch-Site": "cross-site"},
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "GET",
            "/api/v1/health",
            headers={"Host": host_header, "Sec-Fetch-Site": "same-site"},
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "GET",
            "/api/v1/health",
            headers={"Host": host_header, "Origin": "https://evil.example"},
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "GET",
            "/api/v1/health",
            headers={
                "Host": host_header,
                "Sec-Fetch-Site": "same-origin",
                "Origin": f"http://{host_header}",
            },
        )
        assert status == HTTP_OK

        sql_body = json.dumps({"sql": "SELECT 1", "dialect": "postgres"})

        status, _, _ = _request(
            port,
            "POST",
            "/api/v1/actions/guard-sql",
            headers={"Host": host_header, "Content-Type": "application/json"},
            body=sql_body,
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "POST",
            "/api/v1/actions/guard-sql",
            headers={
                "Host": host_header,
                "Content-Type": "application/json",
                "X-Verity-View-Token": "wrong-token",
            },
            body=sql_body,
        )
        assert status == HTTP_FORBIDDEN

        status, _, body = _request(
            port,
            "POST",
            "/api/v1/actions/guard-sql",
            headers={
                "Host": host_header,
                "Content-Type": "application/json",
                "X-Verity-View-Token": token,
            },
            body=sql_body,
        )
        assert status == HTTP_OK
        assert json.loads(body.decode("utf-8")).get("allowed") is True

    with _running_server(
        artifact_paths=[tmp_path], workspace_root=tmp_path, strict_auth=True
    ) as strict_server:
        port = int(strict_server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        status, _, _ = _request(
            port, "GET", "/api/v1/runs", headers={"Host": host_header}
        )
        assert status == HTTP_FORBIDDEN

        status, _, _ = _request(
            port,
            "GET",
            "/api/v1/runs",
            headers={
                "Host": host_header,
                "X-Verity-View-Token": strict_server.session_token,
            },
        )
        assert status == HTTP_OK

    with _running_server(
        artifact_paths=[tmp_path], workspace_root=tmp_path, read_only=True
    ) as read_only_server:
        port = int(read_only_server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        status, _, body = _request(
            port,
            "POST",
            "/api/v1/actions/guard-sql",
            headers={
                "Host": host_header,
                "Content-Type": "application/json",
                "X-Verity-View-Token": read_only_server.session_token,
            },
            body=json.dumps({"sql": "SELECT 1", "dialect": "postgres"}),
        )
        assert status == HTTP_FORBIDDEN
        assert json.loads(body.decode("utf-8"))["error"] == "READ_ONLY_MODE"


def test_indexer_classification_pagination_and_scrubbing(tmp_path: Path) -> None:
    """AC-47.3: artifact classification, pagination, and secret redaction."""
    from verity.viewer.indexer import ArtifactIndex

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert ArtifactIndex([empty_dir]).list_runs() == []

    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir()

    scan_report = {
        "summary": {"total_findings": 3, "scanned_files_count": 1},
        "findings": [
            {
                "rule_id": "SEC-STATIC-SECRET-IN-CONFIG",
                "severity": "HIGH",
                "title": "Hardcoded API key",
                "message": (
                    f"Found key {SECRET_TOKEN} and DSN "
                    f"postgres://admin:{DSN_PASSWORD}@db.local:5432/prod"
                ),
                "file_path": "mcp.json",
                "line_number": 3,
            },
            {
                "rule_id": "SEC-PEM-PRIVATE-KEY",
                "severity": "CRITICAL",
                "title": "Embedded private key",
                "message": (
                    "-----BEGIN RSA PRIVATE KEY-----\n"
                    f"{PEM_BODY}\n"
                    "-----END RSA PRIVATE KEY-----"
                ),
                "file_path": "mcp.json",
                "line_number": 9,
            },
            {
                "rule_id": "DIAG-001",
                "severity": "INFO",
                "title": "Benign diagnostic finding",
                "message": "Safe informational note",
                "file_path": "mcp.json",
                "line_number": 12,
            },
        ],
    }
    (artifacts_dir / "scan_report.json").write_text(
        json.dumps(scan_report), encoding="utf-8"
    )

    test_report = {
        "results": [
            {
                "name": "sqlite-basic",
                "status": "PASS",
                "vulnerable_breached": True,
                "secure_defended": True,
                "message": "Benign test passed",
            }
        ]
    }
    (artifacts_dir / "test_report.json").write_text(
        json.dumps(test_report), encoding="utf-8"
    )

    sbom_report = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "application",
                "name": "fs-server",
                "version": "1.0.0",
                "purl": "pkg:npm/fs-server@1.0.0",
            }
        ],
    }
    (artifacts_dir / "sbom.cdx.json").write_text(
        json.dumps(sbom_report), encoding="utf-8"
    )

    stream_lines = [
        json.dumps({"ts": f"2026-01-01T00:00:0{index}Z", "event": "tool_call", "seq": index})
        for index in range(5)
    ]
    (artifacts_dir / "mcp_stream.log").write_text(
        "\n".join(stream_lines) + "\n", encoding="utf-8"
    )

    sarif_report = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
            "Schemata/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "OfflineTool", "rules": []}},
                "results": [
                    {
                        "ruleId": "OFF-1",
                        "level": "warning",
                        "message": {"text": "Offline SARIF finding"},
                    }
                ],
            }
        ],
    }
    (artifacts_dir / "offline.sarif").write_text(
        json.dumps(sarif_report), encoding="utf-8"
    )

    with _running_server(
        artifact_paths=[artifacts_dir], workspace_root=tmp_path
    ) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        status, _, body = _request(
            port, "GET", "/api/v1/runs", headers={"Host": host_header}
        )
        assert status == HTTP_OK
        listing = json.loads(body.decode("utf-8"))
        runs = listing["runs"] if isinstance(listing, dict) else listing
        assert isinstance(runs, list)

        kinds = {str(run.get("kind")) for run in runs}
        assert {
            "verity.scan.v1",
            "verity.test.v1",
            "verity.sbom.v1",
            "verity.stream.jsonl",
            "sarif.v2.1.0",
        } <= kinds

        scan_id = next(
            str(run["id"]) for run in runs if run.get("kind") == "verity.scan.v1"
        )

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{scan_id}?offset=1&limit=2",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        page = json.loads(body.decode("utf-8"))
        items = page.get("findings") or page.get("items")
        assert isinstance(items, list)
        assert len(items) == 2

        for path in (
            f"/api/v1/runs/{scan_id}?offset=1&limit=2",
            f"/api/v1/runs/{scan_id}",
        ):
            status, _, body = _request(
                port, "GET", path, headers={"Host": host_header}
            )
            assert status == HTTP_OK
            text = body.decode("utf-8")
            assert SECRET_TOKEN not in text
            assert DSN_PASSWORD not in text
            assert PEM_BODY not in text
            assert "Benign diagnostic finding" in text
            assert "Safe informational note" in text


def test_activity_log_and_sse_events(tmp_path: Path) -> None:
    """AC-47.5: concise scrubbed terminal logs, activity API, and SSE stream."""
    from verity.viewer.activity import ActivityLogBuffer

    stream = io.StringIO()
    buffer = ActivityLogBuffer(stream=stream)
    buffer.record(
        "SCAN",
        "\x1b[31mALERT\x1b[0m\x07\nnewline " + SECRET_TOKEN,
    )

    output = stream.getvalue()
    emitted = [line for line in output.splitlines() if line.strip()]
    assert len(emitted) == 1
    assert TERMINAL_LINE_PATTERN.match(emitted[0]) is not None
    assert "\x1b" not in output
    assert "\x07" not in output
    assert SECRET_TOKEN not in output

    events = buffer.list_events()
    assert events
    for event in events:
        serialized = json.dumps(event)
        assert "\x1b" not in serialized
        assert "\x07" not in serialized
        assert SECRET_TOKEN not in serialized

    activity_stream = io.StringIO()
    with _running_server(
        artifact_paths=[tmp_path],
        workspace_root=tmp_path,
        activity_stream=activity_stream,
    ) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"
        token = server.session_token

        quiet_snapshot = activity_stream.getvalue()
        _request(port, "GET", "/static/app.js", headers={"Host": host_header})
        _request(port, "GET", "/api/v1/health", headers={"Host": host_header})
        assert activity_stream.getvalue() == quiet_snapshot

        status, _, _ = _request(
            port,
            "POST",
            "/api/v1/actions/guard-sql",
            headers={
                "Host": host_header,
                "Content-Type": "application/json",
                "X-Verity-View-Token": token,
            },
            body=json.dumps({"sql": "SELECT 1", "dialect": "postgres"}),
        )
        assert status == HTTP_OK

        after_action = activity_stream.getvalue()
        assert after_action.startswith(quiet_snapshot)
        added = after_action[len(quiet_snapshot):]
        added_lines = [line for line in added.splitlines() if line.strip()]
        assert len(added_lines) == 1
        assert TERMINAL_LINE_PATTERN.match(added_lines[0]) is not None

        status, _, body = _request(
            port, "GET", "/api/v1/activity", headers={"Host": host_header}
        )
        assert status == HTTP_OK
        activity_payload = json.loads(body.decode("utf-8"))
        recorded = (
            activity_payload["events"]
            if isinstance(activity_payload, dict)
            else activity_payload
        )
        assert recorded
        assert any("SQL" in json.dumps(event) for event in recorded)

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(
                "GET", "/api/v1/events", headers={"Host": host_header}
            )
            response = connection.getresponse()
            assert response.status == HTTP_OK
            assert "text/event-stream" in _header(
                dict(response.getheaders()), "Content-Type"
            )

            initial = response.readline()
            assert initial
            assert response.readline() in (b"", b"\n", b"\r\n")

            status, _, _ = _request(
                port,
                "POST",
                "/api/v1/actions/guard-sql",
                headers={
                    "Host": host_header,
                    "Content-Type": "application/json",
                    "X-Verity-View-Token": token,
                },
                body=json.dumps({"sql": "SELECT 1", "dialect": "postgres"}),
            )
            assert status == HTTP_OK

            frame_lines: list[str] = []
            for _ in range(50):
                raw = response.readline()
                if not raw:
                    break
                frame_lines.append(raw.decode("utf-8", errors="replace"))
                if frame_lines[-1].startswith("event: activity"):
                    break
            assert any(line.startswith("event: activity") for line in frame_lines)
        finally:
            connection.close()
