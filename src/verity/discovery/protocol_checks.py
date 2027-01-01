"""HTTP protocol hygiene checks for MCP endpoints (TASK-132).

Pure-stdlib implementation; the default MCP HTTP client is lazily
imported inside :func:`run_http_protocol_checks` so tests can
monkeypatch ``mcp_fingerprints.transport``.
"""

from __future__ import annotations

import json
from typing import Any

_CURRENT_PROTOCOL_FLOOR = "2026-07-28"


def _finding(
    rule_id: str,
    cwe: str,
    severity: str,
    title: str,
    message: str,
    url: str,
    server_name: str,
    remediation: str = "",
) -> dict[str, Any]:
    """Build a normalized protocol-check finding payload."""
    return {
        "rule_id": rule_id,
        "cwe": cwe,
        "severity": severity,
        "title": title,
        "message": message,
        "file_path": url,
        "line_number": "-",
        "server_name": server_name,
        "source": "PROTOCOL",
        "remediation": remediation,
    }


def _payload(response: Any) -> dict[str, Any]:
    """Return a dict view of ``response``, tolerating any payload shape."""
    if response is None:
        return {}
    if isinstance(response, dict):
        return dict(response)
    try:
        if hasattr(response, "json"):
            data = response.json()
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _status_code(response: Any) -> int | None:
    """Return the integer HTTP status code, or ``None`` when unavailable."""
    if response is None:
        return None
    code = getattr(response, "status_code", None)
    if code is None:
        return None
    try:
        return int(code)
    except (TypeError, ValueError):
        return None


def _response_text(response: Any) -> str:
    """Return the raw response text, or an empty string when absent."""
    if response is None:
        return ""
    text = getattr(response, "text", None)
    return str(text) if text else ""


def _response_success(response: Any) -> bool:
    """Return True when ``response`` reports a successful 2xx/ok outcome."""
    code = _status_code(response)
    if code is not None:
        return 200 <= code < 300
    ok = getattr(response, "ok", None)
    if ok is not None:
        return bool(ok)
    return False


def _check_legacy_protocol(
    client: Any, url: str, server_name: str
) -> list[dict[str, Any]]:
    """Emit an INFO finding when the server negotiates a legacy protocol."""
    findings: list[dict[str, Any]] = []
    try:
        response = client.discover()
    except Exception:
        return findings
    version = str(_payload(response).get("protocol_version") or "")
    if not version:
        return findings
    if version < _CURRENT_PROTOCOL_FLOOR:
        findings.append(
            _finding(
                rule_id="MCP-PROTO-LEGACY-STATEFUL",
                cwe="CWE-1104",
                severity="INFO",
                title="Legacy stateful MCP protocol version negotiated",
                message=(
                    "Server negotiated legacy MCP protocol version "
                    f"{version}."
                ),
                url=url,
                server_name=server_name,
                remediation=(
                    "Upgrade the server to the current MCP protocol version."
                ),
            )
        )
    return findings


def _check_stack_trace_leak(
    client: Any, url: str, server_name: str
) -> list[dict[str, Any]]:
    """Detect a Python traceback leaked in an HTTP response body."""
    findings: list[dict[str, Any]] = []
    try:
        if hasattr(client, "call_rpc"):
            response = client.call_rpc(
                "initialize", strip_headers=["mcp-session-id"]
            )
        elif hasattr(client, "discover"):
            response = client.discover(
                strip_headers=["mcp-session-id"]
            )
        else:
            return findings
    except Exception:
        return findings
    haystack = (
        json.dumps(_payload(response), default=str)
        + " "
        + _response_text(response)
    )
    if "Traceback" in haystack:
        findings.append(
            _finding(
                rule_id="MCP-HTTP-STACK-TRACE-LEAK",
                cwe="CWE-209",
                severity="MEDIUM",
                title="Stack trace leaked in HTTP response",
                message=(
                    "Server returned a stack trace in an HTTP response."
                ),
                url=url,
                server_name=server_name,
                remediation=(
                    "Return generic error payloads in production responses "
                    "and log traces server-side."
                ),
            )
        )
    return findings


def _check_unadvertised_hang(
    client: Any, url: str, server_name: str
) -> list[dict[str, Any]]:
    """Detect timeouts on unadvertised endpoints (single-finding dedup)."""
    findings: list[dict[str, Any]] = []
    timed_out = False

    def _attempt(call: Any) -> None:
        nonlocal timed_out
        try:
            call()
        except TimeoutError:
            timed_out = True
        except Exception:
            pass

    if hasattr(client, "discover"):
        _attempt(lambda: client.discover(probe_unadvertised=True))
    if hasattr(client, "call_rpc"):
        _attempt(lambda: client.call_rpc("prompts/list"))
        _attempt(lambda: client.call_rpc("resources/list"))

    if timed_out:
        findings.append(
            _finding(
                rule_id="MCP-HTTP-UNADVERTISED-HANG",
                cwe="CWE-400",
                severity="MEDIUM",
                title="Unadvertised endpoint request hangs",
                message=(
                    "Server hung on an unadvertised endpoint request."
                ),
                url=url,
                server_name=server_name,
                remediation=(
                    "Ensure unadvertised endpoints either respond or are "
                    "explicitly rejected."
                ),
            )
        )
    return findings


def _dns_rebinding_probe(
    client: Any,
    url: str,
    server_name: str,
    header_name: str,
    header_value: str,
    rule_id: str,
) -> list[dict[str, Any]]:
    """Emit a finding when the server accepts an untrusted header value."""
    findings: list[dict[str, Any]] = []
    headers = {header_name: header_value}
    response = None
    try:
        if hasattr(client, "request"):
            response = client.request("POST", url, headers=headers)
        elif hasattr(client, "post"):
            response = client.post(url, headers=headers)
        else:
            return findings
    except Exception:
        return findings
    if _response_success(response):
        findings.append(
            _finding(
                rule_id=rule_id,
                cwe="CWE-346",
                severity="HIGH",
                title=(
                    f"Server accepted untrusted {header_name} header "
                    "(DNS rebinding)"
                ),
                message=(
                    "Server accepted a request with untrusted "
                    f"{header_name} header '{header_value}'."
                ),
                url=url,
                server_name=server_name,
                remediation=(
                    f"Validate the {header_name} header against an "
                    "explicit allowlist."
                ),
            )
        )
    return findings


def run_http_protocol_checks(
    url: str,
    server_name: str,
    client: Any | None = None,
) -> list[dict[str, Any]]:
    """Run HTTP protocol hygiene checks against ``url`` and return findings."""
    if client is None:
        from mcp_fingerprints.transport import McpHttpClient

        try:
            client = McpHttpClient(url)
        except TypeError:
            client = McpHttpClient()

    findings: list[dict[str, Any]] = []
    findings.extend(_check_legacy_protocol(client, url, server_name))
    findings.extend(_check_stack_trace_leak(client, url, server_name))
    findings.extend(_check_unadvertised_hang(client, url, server_name))
    findings.extend(
        _dns_rebinding_probe(
            client,
            url,
            server_name,
            "Origin",
            "https://evil.example",
            "MCP-HTTP-DNS-REBINDING-ORIGIN",
        )
    )
    findings.extend(
        _dns_rebinding_probe(
            client,
            url,
            server_name,
            "Host",
            "evil.example",
            "MCP-HTTP-DNS-REBINDING-HOST",
        )
    )
    return findings


__all__ = ["run_http_protocol_checks"]
