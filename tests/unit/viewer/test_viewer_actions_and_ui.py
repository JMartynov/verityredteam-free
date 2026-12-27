"""ATDD tests for M47 viewer actions, static UI, and plugin registry.

Covers AC-47.4 (interactive in-process actions + M40 Pro gates), AC-47.6
(bundled static packaging, strict CSP, XSS-safe DOM usage), and AC-47.7
(ViewerRegistry extensibility).
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.resources
import io
import json
import re
import threading
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

import pytest

HTTP_OK = 200
HTTP_FORBIDDEN = 403

SECRET_TOKEN = "sk-proj-1234567890abcdefghijklmnop"

TERMINAL_LINE_PATTERN = re.compile(r"^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\] [A-Z0-9_-]+ ")


class _ViewerServer(Protocol):
    """Structural subset of the viewer server used by these tests."""

    session_token: str
    server_address: tuple[str, int]

    def serve_forever(self) -> None: ...

    def shutdown(self) -> None: ...

    def server_close(self) -> None: ...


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


def _post_json(
    port: int,
    host_header: str,
    path: str,
    payload: dict[str, object],
    *,
    token: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """POST a JSON body to the viewer API, optionally with the session token."""
    headers = {"Host": host_header, "Content-Type": "application/json"}
    if token:
        headers["X-Verity-View-Token"] = token
    return _request(port, "POST", path, headers=headers, body=json.dumps(payload))


def _list_runs(port: int, host_header: str) -> list[dict[str, object]]:
    """Fetch the indexed artifact listing from ``/api/v1/runs``."""
    status, _, body = _request(
        port, "GET", "/api/v1/runs", headers={"Host": host_header}
    )
    assert status == HTTP_OK
    payload = json.loads(body.decode("utf-8"))
    runs = payload["runs"] if isinstance(payload, dict) else payload
    assert isinstance(runs, list)
    return [run for run in runs if isinstance(run, dict)]


def _first_list(payload: object, keys: tuple[str, ...]) -> list[object] | None:
    """Return the first list-valued field from ``payload`` matching ``keys``."""
    if not isinstance(payload, dict):
        return None
    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return value
    return None


def test_interactive_actions_and_pro_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-47.4: in-process actions succeed and Pro surfaces fail closed."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "unsafe": {
                        "command": "npx",
                        "args": ["-y", "some-mcp-pkg"],
                        "env": {"API_KEY": SECRET_TOKEN},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    with _running_server(artifact_paths=[tmp_path], workspace_root=proj) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"
        token = server.session_token

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/guard-sql",
            {"sql": "SELECT 1; DROP TABLE users;", "dialect": "postgres"},
            token=token,
        )
        assert status == HTTP_OK
        destructive = json.loads(body.decode("utf-8"))
        assert destructive["allowed"] is False
        assert bool(destructive.get("rule_id")) is True

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/guard-sql",
            {
                "sql": "SELECT id, email FROM users WHERE id = $1",
                "params": [42],
                "dialect": "postgres",
            },
            token=token,
        )
        assert status == HTTP_OK
        assert json.loads(body.decode("utf-8"))["allowed"] is True

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/guard-sql",
            {
                "sql": "SELECT id, email FROM users WHERE name LIKE $1",
                "params": ["100%_test"],
                "dialect": "postgres",
                "projection": {
                    "row": {"id": 1, "email": "a@b.c", "secret_hash": "xyz"},
                    "allowlist": ["id", "email"],
                },
                "like_pattern": "100%_test",
            },
            token=token,
        )
        assert status == HTTP_OK
        sanitized = json.loads(body.decode("utf-8"))
        assert sanitized["allowed"] is True
        projected = sanitized["projected_row"]
        assert projected == {"id": 1, "email": "a@b.c"}
        assert "secret_hash" not in projected
        escaped = sanitized["sanitized_like"]
        assert "\\%" in escaped
        assert "\\_" in escaped

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/test",
            {"mode": "demo", "target": "sqlite-basic"},
            token=token,
        )
        assert status == HTTP_OK
        demo = json.loads(body.decode("utf-8"))
        demo_results = demo["results"]
        assert isinstance(demo_results, list)
        assert any(
            result.get("vulnerable_breached") is True
            and result.get("secure_defended") is True
            for result in demo_results
        )

        runs = _list_runs(port, host_header)
        assert any(str(run.get("kind")) == "verity.test.v1" for run in runs)

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/lookup",
            {"mode": "vuln", "query": "mcp"},
            token=token,
        )
        assert status == HTTP_OK
        advisories = _first_list(
            json.loads(body.decode("utf-8")),
            ("results", "matches", "advisories"),
        )
        assert advisories

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/lookup",
            {
                "mode": "fingerprint",
                "tools": [{"name": "read_file", "description": "Read a file"}],
            },
            token=token,
        )
        assert status == HTTP_OK
        fingerprints = _first_list(
            json.loads(body.decode("utf-8")),
            ("results", "matches", "fingerprints"),
        )
        assert fingerprints is not None

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/scan",
            {"path": str(proj)},
            token=token,
        )
        assert status == HTTP_OK
        scan_payload = json.loads(body.decode("utf-8"))
        run_id = str(scan_payload["run_id"])
        assert run_id in {str(run.get("id")) for run in _list_runs(port, host_header)}

        for fmt in ("json", "md", "html", "cyclonedx", "spdx"):
            status, _, export_body = _request(
                port,
                "GET",
                f"/api/v1/runs/{run_id}/export?fmt={fmt}",
                headers={"Host": host_header},
            )
            assert status == HTTP_OK
            assert export_body

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{run_id}",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        detail = json.loads(body.decode("utf-8"))
        findings = detail.get("findings") or detail.get("items") or []
        fingerprint = next(
            (str(item["fingerprint"]) for item in findings if item.get("fingerprint")),
            "",
        )
        assert fingerprint

        status, _, _ = _post_json(
            port,
            host_header,
            "/api/v1/actions/baseline",
            {
                "action": "suppress",
                "fingerprint": fingerprint,
                "reason": "Accepted risk",
            },
            token=token,
        )
        assert status == HTTP_OK
        baseline_path = proj / ".verity-baseline.json"
        assert baseline_path.is_file()

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{run_id}",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        suppressed_detail = json.loads(body.decode("utf-8"))
        suppressed_items = (
            suppressed_detail.get("findings") or suppressed_detail.get("items") or []
        )
        suppressed_matches = [
            item
            for item in suppressed_items
            if str(item.get("fingerprint")) == fingerprint
        ]
        assert suppressed_matches
        assert any(
            bool(item.get("suppressed")) or "suppression" in item
            for item in suppressed_matches
        )

        status, _, _ = _post_json(
            port,
            host_header,
            "/api/v1/actions/baseline",
            {"action": "unsuppress", "fingerprint": fingerprint},
            token=token,
        )
        assert status == HTTP_OK
        baseline_text = baseline_path.read_text(encoding="utf-8")
        assert fingerprint not in baseline_text

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{run_id}",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        restored_detail = json.loads(body.decode("utf-8"))
        restored_items = (
            restored_detail.get("findings") or restored_detail.get("items") or []
        )
        restored_matches = [
            item
            for item in restored_items
            if str(item.get("fingerprint")) == fingerprint
        ]
        assert restored_matches
        assert all(
            not item.get("suppressed") and "suppression" not in item
            for item in restored_matches
        )

        monkeypatch.setattr("verity.cli._pro_plugin_available", lambda: False)
        monkeypatch.setattr("verity.cli._iter_plugin_entry_points", lambda: [])

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{run_id}/export?fmt=sarif",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        sarif_export = json.loads(body.decode("utf-8"))
        assert sarif_export["version"] == "2.1.0"
        assert sarif_export["runs"][0]["results"]
        assert "PRO_FEATURE_REQUIRED" not in body.decode("utf-8")

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/explain",
            {"run_id": run_id},
            token=token,
        )
        assert status == HTTP_FORBIDDEN
        assert json.loads(body.decode("utf-8"))["error"] == "PRO_FEATURE_REQUIRED"

        sample_sarif = {
            "$schema": (
                "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
                "Schemata/sarif-schema-2.1.0.json"
            ),
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "FreeOfflineTool", "rules": []}},
                    "results": [
                        {
                            "ruleId": "FREE-1",
                            "level": "warning",
                            "message": {"text": "Offline free SARIF"},
                        }
                    ],
                }
            ],
        }
        (tmp_path / "sample.sarif").write_text(
            json.dumps(sample_sarif), encoding="utf-8"
        )

        sarif_runs = [
            run
            for run in _list_runs(port, host_header)
            if str(run.get("kind")) == "sarif.v2.1.0"
        ]
        assert sarif_runs
        sarif_run = next(
            (run for run in sarif_runs if "sample.sarif" in json.dumps(run)),
            sarif_runs[0],
        )
        sarif_id = str(sarif_run["id"])
        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{sarif_id}",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        assert "FREE-1" in body.decode("utf-8")


def test_static_packaging_csp_and_xss_safety() -> None:
    """AC-47.6: bundled zero-CDN SPA with native primitives and safe DOM use."""
    static_root = importlib.resources.files("verity.viewer").joinpath("static")

    index_file = static_root.joinpath("index.html")
    style_file = static_root.joinpath("style.css")
    app_file = static_root.joinpath("app.js")
    assert index_file.is_file()
    assert style_file.is_file()
    assert app_file.is_file()

    repo_root = Path(__file__).resolve().parents[3]
    pyproject = tomllib.loads(
        (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    )
    package_data = pyproject["tool"]["setuptools"]["package-data"]
    assert "verity.viewer" in package_data
    assert any("static" in str(pattern) for pattern in package_data["verity.viewer"])

    html = index_file.read_text(encoding="utf-8")
    css = style_file.read_text(encoding="utf-8")

    for text in (html, css):
        sanitized = text.replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in sanitized
        assert "https://" not in sanitized

    scripts: dict[str, str] = {}
    for entry in static_root.rglob("*.js"):
        scripts[str(entry)] = entry.read_text(encoding="utf-8")
    assert scripts
    for text in scripts.values():
        assert ".innerHTML" not in text
        assert "insertAdjacentHTML" not in text
        assert "document.write" not in text

    assert re.search(r"style\s*=", html, re.IGNORECASE) is None
    for match in re.finditer(
        r"<script\b([^>]*)>(.*?)</script\s*>", html, re.IGNORECASE | re.DOTALL
    ):
        assert "src=" in match.group(1).lower()
        assert match.group(2).strip() == ""

    assert '<meta name="color-scheme"' in html
    assert "<dialog" in html
    assert "popover" in html
    assert "light-dark(" in css

    combined_js = "\n".join(scripts.values())
    haystack = "\n".join((html, css, combined_js))
    assert "moveBefore" in combined_js
    assert "until-found" in haystack
    for names in (
        ("findings",),
        ("scan-studio", "scan_studio"),
        ("guards",),
        ("intel",),
        ("sbom",),
        ("stream",),
    ):
        assert any(name in haystack for name in names)


def test_viewer_registry_extensibility(tmp_path: Path) -> None:
    """AC-47.7: ViewerRegistry adds parsers and token-gated routes."""
    from verity.viewer import ViewerRegistry

    registry = ViewerRegistry()
    assert registry is not None

    registry.register_artifact_parser(
        "custom.demo.v1",
        lambda path, _text: path.suffix == ".cdemo",
        lambda path, text: {
            "kind": "custom.demo.v1",
            "items": [{"msg": text.strip()}],
        },
    )
    registry.register_api_route(
        "GET",
        "/api/v1/custom/ping",
        lambda request: (HTTP_OK, {"pong": True}),
        requires_token=False,
    )
    registry.register_api_route(
        "POST",
        "/api/v1/custom/echo",
        lambda request: (HTTP_OK, {"echo": request.body}),
        requires_token=True,
    )

    (tmp_path / "sample.cdemo").write_text("hello custom", encoding="utf-8")

    with _running_server(
        artifact_paths=[tmp_path],
        workspace_root=tmp_path,
        registry=registry,
    ) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        assert any(
            str(run.get("kind")) == "custom.demo.v1"
            for run in _list_runs(port, host_header)
        )

        status, _, body = _request(
            port, "GET", "/api/v1/custom/ping", headers={"Host": host_header}
        )
        assert status == HTTP_OK
        assert json.loads(body.decode("utf-8")) == {"pong": True}

        status, _, _ = _post_json(
            port, host_header, "/api/v1/custom/echo", {"ok": 1}
        )
        assert status == HTTP_FORBIDDEN

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/custom/echo",
            {"ok": 1},
            token=server.session_token,
        )
        assert status == HTTP_OK
        assert json.loads(body.decode("utf-8")) == {"echo": {"ok": 1}}


def test_lookup_cve_2025_49596_reports_severity(tmp_path: Path) -> None:
    """Regression: CVE ID lookups resolve real severity instead of NONE."""
    proj = tmp_path / "proj"
    proj.mkdir()

    with _running_server(artifact_paths=[tmp_path], workspace_root=proj) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/lookup",
            {"mode": "vuln", "identifier": "CVE-2025-49596"},
            token=server.session_token,
        )
        assert status == HTTP_OK
        payload = json.loads(body.decode("utf-8"))
        assert payload["ok"] is True
        results = payload.get("results") or []
        assert results
        result = results[0]
        assert result.get("is_vulnerable") is True
        assert result.get("max_severity") != "NONE"

        vulnerabilities = result.get("vulnerabilities") or []
        assert vulnerabilities
        vuln = vulnerabilities[0]
        assert vuln.get("summary")
        assert "package_name" in vuln
        assert vuln.get("references")


def test_scan_preset_owasp_sbom_persists_compliance_and_components(
    tmp_path: Path,
) -> None:
    """Regression: scan reports carry compliance and CycloneDX components."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "demo": {"command": "npx", "args": ["-y", "example-mcp"]}
                }
            }
        ),
        encoding="utf-8",
    )

    with _running_server(artifact_paths=[tmp_path], workspace_root=proj) as server:
        port = int(server.server_address[1])
        host_header = f"127.0.0.1:{port}"

        status, _, body = _post_json(
            port,
            host_header,
            "/api/v1/actions/scan",
            {"path": str(proj), "preset": "owasp_sbom"},
            token=server.session_token,
        )
        assert status == HTTP_OK
        scan_payload = json.loads(body.decode("utf-8"))
        assert scan_payload["ok"] is True
        run_id = str(scan_payload["run_id"])

        status, _, body = _request(
            port,
            "GET",
            f"/api/v1/runs/{run_id}",
            headers={"Host": host_header},
        )
        assert status == HTTP_OK
        detail = json.loads(body.decode("utf-8"))

        compliance = detail.get("compliance")
        assert isinstance(compliance, dict)
        categories = compliance.get("categories")
        assert isinstance(categories, dict)
        assert "MCP01" in categories

        components = detail.get("components")
        assert isinstance(components, list)
        assert components
        assert any(
            "name" in component and "purl" in component
            for component in components
            if isinstance(component, dict)
        )
