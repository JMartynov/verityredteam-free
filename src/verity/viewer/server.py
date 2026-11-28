"""Loopback HTTP server that powers ``verity view`` (M47)."""

from __future__ import annotations

import contextlib
import importlib.resources
import json
import mimetypes
import os
import queue
import secrets
import sys
import threading
import time
import urllib.parse
import webbrowser
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from verity.viewer import ViewerRegistry, ViewerRequest
from verity.viewer.actions import (
    ProFeatureRequiredError,
    export_run_artifact,
    get_mcp_status,
    run_baseline_action,
    run_guard_sql_action,
    run_lookup_action,
    run_scan_action,
    run_test_action,
)
from verity.viewer.activity import ActivityLogBuffer
from verity.viewer.indexer import ArtifactIndex, scrub_payload

__all__ = [
    "LOOPBACK_HOSTS",
    "ViewerHTTPServer",
    "create_viewer_server",
    "run_viewer",
    "should_open_browser",
    "validate_loopback_host",
]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_CLIENT_IPS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})


def validate_loopback_host(host: str) -> str:
    """Return ``host`` if it is a loopback address, else raise ``ValueError``."""
    candidate = (host or "").strip()
    if candidate not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Host '{host}' is not loopback; the viewer refuses to bind."
        )
    return candidate


def should_open_browser(
    *, no_open: bool = False, env: Mapping[str, str] | None = None
) -> bool:
    """Return True when a browser should be launched for the viewer."""
    if no_open:
        return False
    env_map: Mapping[str, str] = env if env is not None else os.environ
    if env_map.get("CI"):
        return False
    return not env_map.get("VERITY_NO_BROWSER")


class ViewerHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server for the viewer, with background artifact watch."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        artifact_paths: list[Path | str],
        workspace_root: Path,
        strict_auth: bool = False,
        read_only: bool = False,
        watch_enabled: bool = True,
        registry: ViewerRegistry | None = None,
        activity_stream: Any = None,
    ) -> None:
        super().__init__(server_address, _ViewerHandler)
        self.session_token = secrets.token_urlsafe(32)
        self.workspace_root = Path(workspace_root)
        self.strict_auth = strict_auth
        self.read_only = read_only
        self.watch_enabled = watch_enabled
        self.registry = registry or ViewerRegistry()
        self.activity = ActivityLogBuffer(
            stream=activity_stream,
            on_event=lambda data: self._broadcast_sse("activity", data),
        )
        self.index = ArtifactIndex(
            artifact_paths,
            registry=self.registry,
            workspace_root=self.workspace_root,
        )
        self.index.apply_baseline_to_runs(self.workspace_root)

        bound_host, bound_port = self.server_address[0], self.server_address[1]
        self.viewer_url = (
            f"http://{bound_host}:{bound_port}/#token={self.session_token}"
        )

        self._sse_subscribers: set[
            queue.Queue[tuple[str, dict[str, Any]]]
        ] = set()
        self._sse_lock = threading.Lock()
        self._closing = threading.Event()
        self._watch_stop = threading.Event()
        self._watch_thread: threading.Thread | None = None
        if self.watch_enabled:
            self._watch_thread = threading.Thread(
                target=self._watch_loop, daemon=True
            )
            self._watch_thread.start()

    def _watch_loop(self) -> None:
        while not self._watch_stop.is_set():
            with contextlib.suppress(Exception):
                added, updated = self.index.refresh()
                for rid in added:
                    self._broadcast_sse("artifact_added", {"id": rid})
                for rid in updated:
                    self._broadcast_sse("artifact_updated", {"id": rid})
            self._watch_stop.wait(0.75)

    def _broadcast_sse(self, name: str, data: dict[str, Any]) -> None:
        with self._sse_lock:
            subscribers = list(self._sse_subscribers)
        for sub in subscribers:
            with contextlib.suppress(Exception):
                sub.put_nowait((name, data))

    def subscribe_sse(
        self,
    ) -> queue.Queue[tuple[str, dict[str, Any]]]:
        sub: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue()
        with self._sse_lock:
            self._sse_subscribers.add(sub)
        return sub

    def unsubscribe_sse(
        self, sub: queue.Queue[tuple[str, dict[str, Any]]]
    ) -> None:
        with self._sse_lock:
            self._sse_subscribers.discard(sub)

    def server_close(self) -> None:
        closing = getattr(self, "_closing", None)
        if closing is not None:
            closing.set()
        watch_stop = getattr(self, "_watch_stop", None)
        if watch_stop is not None:
            watch_stop.set()
        watch_thread = getattr(self, "_watch_thread", None)
        if watch_thread is not None and watch_thread.is_alive():
            watch_thread.join(timeout=2)
        super().server_close()


class _ViewerHandler(BaseHTTPRequestHandler):
    server: ViewerHTTPServer

    def log_message(self, *_args: Any, **_kwargs: Any) -> None:
        return

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    # ------------------------------------------------------------------ gate

    def _passes_security_gate(self, method: str, path: str) -> bool:
        server = self.server
        bound_port = int(server.server_address[1])

        if self.client_address[0] not in _CLIENT_IPS:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "FORBIDDEN_CLIENT"},
            )
            return False

        host_header = (self.headers.get("Host") or "").strip().lower()
        allowed_hosts = {
            f"127.0.0.1:{bound_port}".lower(),
            f"localhost:{bound_port}".lower(),
            f"[::1]:{bound_port}".lower(),
        }
        if host_header not in allowed_hosts:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "FORBIDDEN_HOST"},
            )
            return False

        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site in ("cross-site", "same-site"):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "FORBIDDEN_ORIGIN"},
            )
            return False

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            allowed_origins = {
                f"http://127.0.0.1:{bound_port}".lower(),
                f"http://localhost:{bound_port}".lower(),
                f"http://[::1]:{bound_port}".lower(),
            }
            if origin not in allowed_origins:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "FORBIDDEN_ORIGIN"},
                )
                return False

        provided = (self.headers.get("X-Verity-View-Token") or "").encode("utf-8")
        token_valid = bool(provided) and secrets.compare_digest(
            provided, server.session_token.encode("utf-8")
        )

        if server.strict_auth and path.startswith("/api/v1/") and not token_valid:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "INVALID_OR_MISSING_TOKEN"},
            )
            return False

        route = server.registry.resolve_route(method, path)
        requires_token = method == "POST" or (route is not None and route[1])

        if requires_token and not token_valid:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "INVALID_OR_MISSING_TOKEN"},
            )
            return False

        if (
            method == "POST"
            and server.read_only
            and path.startswith("/api/v1/actions/")
        ):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "error": "READ_ONLY_MODE",
                    "message": "Viewer is running in read-only mode.",
                },
            )
            return False

        return True

    # ------------------------------------------------------------------ dispatch

    def _dispatch(self, method: str) -> None:
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if not self._passes_security_gate(method, path):
                return
            self._route(method, path, query)
        except Exception as exc:  # pragma: no cover - defensive
            with contextlib.suppress(Exception):
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": str(exc)},
                )

    def _route(
        self, method: str, path: str, query: dict[str, list[str]]
    ) -> None:
        route = self.server.registry.resolve_route(method, path)
        if route is not None:
            handler, _requires_token = route
            body, raw_body = self._read_body()
            request = ViewerRequest(
                method=method,
                path=path,
                query=query,
                headers={key: value for key, value in self.headers.items()},
                body=body,
                raw_body=raw_body,
                server=self.server,
            )
            try:
                result = handler(request)
            except Exception as exc:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": str(exc)},
                )
                return
            if isinstance(result, tuple) and len(result) == 2:
                status, payload = result
                self._send_json(status, payload)
            else:
                self._send_json(HTTPStatus.OK, result)
            return

        if method == "GET" and path in ("/", "/index.html"):
            self._serve_static("index.html", "text/html; charset=utf-8")
            return
        if method == "GET" and path == "/favicon.ico":
            self._send_bytes(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
            return
        if method == "GET" and path.startswith("/static/"):
            self._serve_static(path[len("/static/") :], None)
            return
        if method == "GET" and path == "/api/v1/health":
            import verity
            from verity.cli import _pro_plugin_available

            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "status": "ok",
                    "version": getattr(verity, "__version__", "0.0.0"),
                    "pro_enabled": bool(_pro_plugin_available()),
                    "loaded_plugins": list(self.server.registry.loaded_plugins),
                    "read_only": self.server.read_only,
                    "watch_enabled": self.server.watch_enabled,
                    "artifact_count": len(self.server.index.list_runs()),
                    "workspace_root": str(self.server.workspace_root),
                    "capabilities": [
                        "scan",
                        "test",
                        "guard-sql",
                        "lookup",
                        "baseline",
                        "mcp-status",
                        "sbom",
                        "stream",
                    ],
                },
            )
            return
        if method == "GET" and path == "/api/v1/runs":
            with contextlib.suppress(Exception):
                added, _updated = self.server.index.refresh()
                if added:
                    self.server.index.apply_baseline_to_runs(
                        self.server.workspace_root
                    )
            self._send_json(
                HTTPStatus.OK, {"runs": self.server.index.list_runs()}
            )
            return
        if method == "GET" and path == "/api/v1/activity":
            self._send_json(
                HTTPStatus.OK, {"events": self.server.activity.list_events()}
            )
            return
        if method == "GET" and path == "/api/v1/tabs":
            self._send_json(
                HTTPStatus.OK, {"tabs": self.server.registry.tabs}
            )
            return
        if method == "GET" and path in (
            "/api/v1/actions/mcp-status",
            "/api/v1/status",
        ):
            self._send_json(HTTPStatus.OK, get_mcp_status())
            return
        if method == "GET" and path == "/api/v1/events":
            self._handle_sse()
            return

        if method == "GET" and path.startswith("/api/v1/runs/"):
            rest = path[len("/api/v1/runs/") :]
            if "/" in rest:
                run_id, _sep, tail = rest.partition("/")
                if tail == "export":
                    self._handle_export(run_id, query)
                    return
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": "NOT_FOUND"},
                )
                return
            run_id = rest
            try:
                offset = max(0, int((query.get("offset") or ["0"])[0]))
                limit = max(0, int((query.get("limit") or ["200"])[0]))
            except ValueError:
                offset, limit = 0, 200
            detail = self.server.index.get_run(
                run_id, offset=offset, limit=limit
            )
            if detail is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": "NOT_FOUND"},
                )
            else:
                self._send_json(HTTPStatus.OK, detail)
            return

        if method == "POST" and path == "/api/v1/explain":
            from verity.mcp_server.protocols import pro_feature_required_response

            self._send_json(
                HTTPStatus.FORBIDDEN,
                pro_feature_required_response(
                    "explain",
                    "AI explainability requires the verity-pro plugin.",
                ),
            )
            return

        if method == "POST" and path.startswith("/api/v1/actions/"):
            self._handle_action(path[len("/api/v1/actions/") :])
            return

        self._send_json(
            HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"}
        )

    # ------------------------------------------------------------------ actions

    def _handle_action(self, action: str) -> None:
        body, _raw = self._read_body()
        payload = body if isinstance(body, dict) else {}
        try:
            if action == "guard-sql":
                result = run_guard_sql_action(payload, self.server.activity)
            elif action == "scan":
                result = run_scan_action(
                    payload,
                    self.server.workspace_root,
                    self.server.index,
                    self.server.activity,
                    emit_sse=self.server._broadcast_sse,
                )
            elif action == "test":
                result = run_test_action(
                    payload,
                    self.server.workspace_root,
                    self.server.index,
                    self.server.activity,
                    emit_sse=self.server._broadcast_sse,
                )
            elif action == "lookup":
                result = run_lookup_action(payload, self.server.activity)
            elif action == "baseline":
                result = run_baseline_action(
                    payload,
                    self.server.workspace_root,
                    self.server.index,
                    self.server.activity,
                )
            else:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": "UNKNOWN_ACTION"},
                )
                return
        except ProFeatureRequiredError as exc:
            from verity.mcp_server.protocols import pro_feature_required_response

            self._send_json(
                HTTPStatus.FORBIDDEN,
                pro_feature_required_response(exc.action, exc.message),
            )
            return
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": str(exc)},
            )
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_export(
        self, run_id: str, query: dict[str, list[str]]
    ) -> None:
        payload = self.server.index.get_raw_run(run_id)
        if payload is None:
            self._send_json(
                HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"}
            )
            return
        record_meta = next(
            (
                meta
                for meta in self.server.index.list_runs()
                if meta["id"] == run_id
            ),
            {},
        )
        combined = {
            "id": run_id,
            "kind": record_meta.get("kind") or "",
            "payload": scrub_payload(payload),
            "audit_records": scrub_payload(
                self.server.index.get_audit_records(run_id)
            ),
        }
        fmt = (query.get("fmt") or ["json"])[0]
        try:
            content_type, filename, body = export_run_artifact(combined, fmt)
        except ProFeatureRequiredError as exc:
            from verity.mcp_server.protocols import pro_feature_required_response

            self._send_json(
                HTTPStatus.FORBIDDEN,
                pro_feature_required_response(exc.action, exc.message),
            )
            return
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": str(exc)},
            )
            return
        self._send_bytes(
            HTTPStatus.OK,
            body,
            content_type,
            extra_headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )

    # ------------------------------------------------------------------ SSE

    def _handle_sse(self) -> None:
        """Stream scrubbed activity events until the client disconnects."""
        subscription = self.server.subscribe_sse()
        last_ping = time.monotonic()
        try:
            try:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                for key, value in _SECURITY_HEADERS.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
            except Exception:
                return
            while not self.server._closing.is_set():
                try:
                    name, data = subscription.get(timeout=2.0)
                except queue.Empty:
                    if time.monotonic() - last_ping < 15.0:
                        continue
                    last_ping = time.monotonic()
                    try:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                    except Exception:
                        break
                    continue
                frame = (
                    f"event: {name}\ndata: {json.dumps(scrub_payload(data))}\n\n"
                ).encode()
                try:
                    self.wfile.write(frame)
                    self.wfile.flush()
                except Exception:
                    break
        finally:
            self.server.unsubscribe_sse(subscription)

    # ------------------------------------------------------------------ IO

    def _read_body(self) -> tuple[Any, bytes]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return None, b""
        try:
            raw = self.rfile.read(length)
        except Exception:
            return None, b""
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/json" in ctype or raw.startswith((b"{", b"[")):
            try:
                return json.loads(raw), raw
            except Exception:
                return raw.decode("utf-8", errors="replace"), raw
        return raw.decode("utf-8", errors="replace"), raw

    def _serve_static(self, rel: str, content_type: str | None) -> None:
        clean_rel = rel.lstrip("/")
        if not clean_rel or "\\" in clean_rel or ".." in Path(clean_rel).parts:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "FORBIDDEN"},
            )
            return
        try:
            static_root = importlib.resources.files("verity.viewer").joinpath(
                "static"
            )
            resource = static_root.joinpath(*Path(clean_rel).parts)
            if not resource.is_file():
                self._send_json(
                    HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"}
                )
                return
            body = resource.read_bytes()
        except (FileNotFoundError, OSError):
            self._send_json(
                HTTPStatus.NOT_FOUND, {"ok": False, "error": "NOT_FOUND"}
            )
            return
        ct = content_type
        if ct is None:
            guess, _ = mimetypes.guess_type(clean_rel)
            ct = guess or "application/octet-stream"
        self._send_bytes(HTTPStatus.OK, body, ct)

    def _send_json(self, status: int, payload: Any) -> None:
        """Serialise ``payload`` after scrubbing secrets and private keys."""
        body = json.dumps(scrub_payload(payload)).encode("utf-8")
        self._send_bytes(status, body, "application/json")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in _SECURITY_HEADERS.items():
            self.send_header(key, value)
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return


def create_viewer_server(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    strict_port: bool = False,
    strict_auth: bool = False,
    read_only: bool = False,
    watch: bool = True,
    artifact_paths: list[Path | str] | None = None,
    workspace_root: Path | str | None = None,
    activity_stream: Any = None,
    registry: ViewerRegistry | None = None,
) -> ViewerHTTPServer:
    """Create (and bind) a viewer server, with optional ephemeral fallback."""
    host = validate_loopback_host(host)
    if workspace_root is None:
        workspace_root = Path.cwd()
    workspace_root = Path(workspace_root)
    paths = list(artifact_paths or [workspace_root])

    def _make(addr_port: int) -> ViewerHTTPServer:
        return ViewerHTTPServer(
            (host, addr_port),
            artifact_paths=paths,
            workspace_root=workspace_root,
            strict_auth=strict_auth,
            read_only=read_only,
            watch_enabled=watch,
            registry=registry,
            activity_stream=activity_stream,
        )

    try:
        return _make(port)
    except OSError:
        if port == 0 or strict_port:
            raise
        return _make(0)


def run_viewer(
    *,
    host: str = "127.0.0.1",
    port: int = 8766,
    strict_port: bool = False,
    strict_auth: bool = False,
    read_only: bool = False,
    watch: bool = True,
    no_open: bool = False,
    artifact_paths: list[Path | str] | None = None,
    workspace_root: Path | str | None = None,
    registry: ViewerRegistry | None = None,
) -> int:
    """Run the viewer until Ctrl-C."""
    try:
        server = create_viewer_server(
            host=host,
            port=port,
            strict_port=strict_port,
            strict_auth=strict_auth,
            read_only=read_only,
            watch=watch,
            artifact_paths=artifact_paths,
            workspace_root=workspace_root,
            registry=registry,
        )
    except (ValueError, OSError) as exc:
        print(f"Viewer failed to start: {exc}", file=sys.stderr)
        return 2

    url = server.viewer_url
    print(f"Verity viewer running at {url}")
    if should_open_browser(no_open=no_open):
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
