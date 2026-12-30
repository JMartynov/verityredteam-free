"""Canonical ATDD tests for AC-102.4 SSE transport wiring."""

from __future__ import annotations

import inspect
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from verity.discovery.transports import sse as sse_module
from verity.discovery.transports.sse import HttpSseDiscoveryTransport


class _CanonicalState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sessions: dict[str, str | None] = {}


class _CanonicalJettyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    session_id = "jetty-sess-123"

    def log_message(self, format_str: str, *args: object) -> None:
        return

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()

    def _record_session(self, method: object) -> None:
        if not isinstance(method, str):
            return
        state = self.server.state
        with state.lock:
            state.sessions[method] = self.headers.get("Mcp-Session-Id")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(body) if body else {}
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        method = payload.get("method")
        request_id = payload.get("id")
        self._record_session(method)

        if method == "initialize":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {
                            "name": "MockJettyMCP",
                            "version": "1.0.0",
                        },
                    },
                },
                extra_headers={"Mcp-Session-Id": self.session_id},
            )
            return

        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if method == "tools/list":
            if self.headers.get("Mcp-Session-Id") != self.session_id:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32000, "message": "missing session"},
                    },
                )
                return
            frame = {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [
                        {"name": "canonical_one"},
                        {"name": "canonical_two"},
                    ]
                },
            }
            data = f"event: message\ndata: {json.dumps(frame)}\n\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
            return

        self._send_json(
            200,
            {"jsonrpc": "2.0", "id": request_id, "result": {}},
        )


def _start_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    server.state = _CanonicalState()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"


def _stop_server(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


def test_uses_canonical_transport() -> None:
    transport = HttpSseDiscoveryTransport(timeout_seconds=3.0)

    candidates = transport._get_candidate_urls("http://127.0.0.1:8080/mcp")
    assert candidates[0] == "http://127.0.0.1:8080/mcp"
    assert any("host.docker.internal" in candidate for candidate in candidates)
    assert any("mock-mcp-targets" in candidate for candidate in candidates)

    server, base = _start_server(_CanonicalJettyHandler)
    try:
        config = SimpleNamespace(url=base, server_name="mock-jetty")
        capability = transport.inspect(config)
        sessions = dict(server.state.sessions)
    finally:
        _stop_server(server)

    assert sessions.get("notifications/initialized") == "jetty-sess-123"
    assert sessions.get("tools/list") == "jetty-sess-123"
    assert capability.is_responsive is True
    assert capability.server_info == {"name": "MockJettyMCP", "version": "1.0.0"}
    assert capability.protocol_version == "2025-03-26"
    assert {tool.get("name") for tool in capability.tools} == {
        "canonical_one",
        "canonical_two",
    }

    source = inspect.getsource(sse_module)
    compact_source = source.replace(" ", "")
    assert "mcp_fingerprints.transport" in source
    assert "McpHttpClient" in source
    assert "allow_private_ips=True" in compact_source
