"""HTTP protocol hygiene checks for MCP endpoints (TASK-132).

Pure-stdlib implementation; the default MCP HTTP client is lazily
imported inside :func:`run_http_protocol_checks` so tests can
monkeypatch ``mcp_fingerprints.transport``.
"""

from __future__ import annotations

import inspect
import json
from typing import Any

_CURRENT_PROTOCOL_FLOOR = "2026-07-28"
_STACK_TRACE_RULE = "MCP-HTTP-STACK-TRACE-LEAK"
_PROBE_TIMEOUT = 1.5

_INITIALIZE_BODY: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": _CURRENT_PROTOCOL_FLOOR,
        "capabilities": {},
        "clientInfo": {"name": "VerityDiscovery", "version": "1.0"},
    },
}

_LAST_PROBES: dict[str, Any] = {
    "origin_check": "skipped",
    "host_check": "skipped",
    "stack_trace_check": "skipped",
    "unadvertised_methods_check": "skipped",
}


def last_protocol_probes() -> dict[str, Any]:
    """Return a copy of the most recent per-probe protocol check outcomes."""
    return dict(_LAST_PROBES)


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
        "cwe_id": cwe,
        "severity": severity,
        "title": title,
        "message": message,
        "file_path": url,
        "line_number": None,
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
    to_dict = getattr(response, "model_dump", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:
            return {}
        if isinstance(data, dict):
            return data
    to_json = getattr(response, "json", None)
    if callable(to_json):
        try:
            data = to_json()
        except Exception:
            return {}
        if isinstance(data, dict):
            return data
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
    parts: list[str] = []
    for attr in ("text", "body_preview"):
        value = getattr(response, attr, None)
        if value:
            parts.append(str(value))
    return " ".join(parts)


def _response_success(response: Any) -> bool:
    """Return True when ``response`` reports a successful 2xx/ok outcome."""
    code = _status_code(response)
    if code is not None:
        return 200 <= code < 300
    ok = getattr(response, "ok", None)
    if ok is not None:
        return bool(ok)
    return False


def _signature(func: Any) -> inspect.Signature | None:
    """Return the signature of ``func``, or ``None`` when unavailable."""
    try:
        return inspect.signature(func)
    except (TypeError, ValueError):
        return None


def _first_positional_name(func: Any) -> str | None:
    """Return the name of the first positional parameter of ``func``."""
    signature = _signature(func)
    if signature is None:
        return None
    for parameter in signature.parameters.values():
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        ):
            return parameter.name
    return None


def _positional_names(func: Any) -> list[str]:
    """Return positional parameter names accepted by ``func``."""
    signature = _signature(func)
    if signature is None:
        return []
    return [
        parameter.name
        for parameter in signature.parameters.values()
        if parameter.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]


def _accepts_positional(func: Any) -> bool:
    """Return True when ``func`` accepts a positional first argument."""
    return _first_positional_name(func) is not None


def _accepts_keyword(func: Any, name: str) -> bool:
    """Return True when ``func`` accepts the keyword argument ``name``."""
    signature = _signature(func)
    if signature is None:
        return False
    for parameter in signature.parameters.values():
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if parameter.name == name and parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _call_discover(
    client: Any,
    url: str,
    *,
    probe_unadvertised: bool = False,
    strip_headers: list[str] | None = None,
    timeout: float | None = None,
) -> Any:
    """Call ``client.discover`` using the client's own signature."""
    discover = getattr(client, "discover", None)
    if not callable(discover):
        return None
    kwargs: dict[str, Any] = {}
    if _accepts_keyword(discover, "probe_unadvertised"):
        kwargs["probe_unadvertised"] = probe_unadvertised
    if strip_headers is not None and _accepts_keyword(
        discover, "strip_headers"
    ):
        kwargs["strip_headers"] = strip_headers
    if timeout is not None and _accepts_keyword(discover, "timeout"):
        kwargs["timeout"] = timeout
    if _accepts_positional(discover):
        return discover(url, **kwargs)
    return discover(**kwargs)


def _call_rpc(
    client: Any,
    url: str,
    method: str,
    *,
    strip_headers: list[str] | None = None,
    timeout: float | None = None,
) -> Any:
    """Call ``client.call_rpc`` using the client's own signature."""
    rpc = getattr(client, "call_rpc", None)
    if not callable(rpc):
        return None
    kwargs: dict[str, Any] = {}
    if strip_headers is not None and _accepts_keyword(rpc, "strip_headers"):
        kwargs["strip_headers"] = strip_headers
    if timeout is not None and _accepts_keyword(rpc, "timeout"):
        kwargs["timeout"] = timeout
    first_name = _first_positional_name(rpc)
    if first_name in ("url", "_url") or len(_positional_names(rpc)) >= 2:
        return rpc(url, method, **kwargs)
    return rpc(method, **kwargs)


def _is_timeout_text(value: Any) -> bool:
    """Return True when ``value`` mentions a timeout/timed-out condition."""
    text = str(value or "").lower()
    return "timed out" in text or "timeout" in text


def _response_error_text(response: Any) -> str:
    """Extract a textual error value from a discovery/rpc response object."""
    if response is None:
        return ""
    error = getattr(response, "error", None)
    if error is None and isinstance(response, dict):
        error = response.get("error")
    if error is None:
        payload = _payload(response)
        if isinstance(payload, dict):
            error = payload.get("error")
    if error is None:
        return ""
    if isinstance(error, str):
        return error
    if isinstance(error, dict):
        return " ".join(str(value) for value in error.values())
    return str(error)


def _rpc_parts(result: Any) -> tuple[Any, Any]:
    """Split an rpc result into ``(response, diagnostic)``."""
    if isinstance(result, dict):
        if "response" in result or "diagnostic" in result:
            return result.get("response"), result.get("diagnostic")
        return result, None
    return (
        getattr(result, "response", result),
        getattr(result, "diagnostic", None),
    )


def _rpc_error_code(response: Any) -> Any:
    """Return the JSON-RPC error ``code`` if present, else ``None``."""
    if response is None:
        return None
    payload = response if isinstance(response, dict) else _payload(response)
    error = payload.get("error") if isinstance(payload, dict) else None
    if error is None:
        error = getattr(response, "error", None)
    if isinstance(error, dict):
        return error.get("code")
    return getattr(error, "code", None)


def _extract_protocol_version(response: Any) -> str:
    """Return the negotiated protocol version advertised by ``response``."""
    version = getattr(response, "protocol_version", None)
    if not version:
        version = _payload(response).get("protocol_version")
    return str(version or "")


def _check_legacy_protocol(
    client: Any,
    url: str,
    server_name: str,
    *,
    discovery: Any = None,
    use_cache: bool = False,
) -> list[dict[str, Any]]:
    """Emit an INFO finding when the server negotiates a legacy protocol."""
    findings: list[dict[str, Any]] = []
    if use_cache:
        response = discovery
    else:
        try:
            response = _call_discover(client, url, timeout=_PROBE_TIMEOUT)
        except Exception:
            return findings
    version = _extract_protocol_version(response)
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


def _raw_findings(response: Any) -> list[Any]:
    """Extract raw finding payloads attached to a discovery response."""
    items: list[Any] = []
    if response is None:
        return items
    raw = getattr(response, "findings", None)
    if raw is None:
        raw = _payload(response).get("findings")
    if isinstance(raw, (list, tuple, set)):
        items.extend(raw)
    diagnostics = getattr(response, "diagnostics", None)
    if isinstance(diagnostics, (list, tuple)):
        for diagnostic in diagnostics:
            nested = getattr(diagnostic, "findings", None)
            if isinstance(nested, (list, tuple)):
                items.extend(nested)
    return items


def _normalize_finding(
    raw: Any, url: str, server_name: str
) -> dict[str, Any] | None:
    """Convert a transport-level finding payload into a Verity finding."""
    payload = raw if isinstance(raw, dict) else _payload(raw)
    rule_id = str(payload.get("rule_id") or "").strip()
    if not rule_id:
        return None
    cwe = payload.get("cwe") or payload.get("cwe_id") or "CWE-209"
    if isinstance(cwe, (list, tuple, set)):
        cwe = ", ".join(str(item) for item in cwe)
    severity = str(payload.get("severity") or "MEDIUM")
    indicators = payload.get("indicators") or []
    evidence = payload.get("evidence") or []
    title = str(payload.get("title") or "")
    if not title:
        if rule_id.upper() == _STACK_TRACE_RULE:
            title = "Stack trace leaked in HTTP response"
        else:
            title = rule_id
    message = str(payload.get("message") or "")
    if not message:
        message = f"Discovery transport reported {rule_id}."
    details: list[str] = []
    if indicators:
        joined_indicators = ", ".join(str(item) for item in indicators)
        details.append(f"indicators={joined_indicators}")
    if evidence:
        joined_evidence = ", ".join(str(item) for item in evidence)
        details.append(f"evidence={joined_evidence}")
    if details:
        message = f"{message} ({'; '.join(details)})"
    remediation = str(payload.get("remediation") or "")
    if not remediation and rule_id.upper() == _STACK_TRACE_RULE:
        remediation = (
            "Return generic error payloads in production responses and "
            "log traces server-side."
        )
    return _finding(
        rule_id=rule_id,
        cwe=str(cwe),
        severity=severity,
        title=title,
        message=message,
        url=url,
        server_name=server_name,
        remediation=remediation,
    )


def _check_stack_trace_leak(
    client: Any,
    url: str,
    server_name: str,
    *,
    discovery: Any = None,
    use_cache: bool = False,
) -> list[dict[str, Any]]:
    """Forward discovery findings and probe for a leaked stack trace."""
    findings: list[dict[str, Any]] = []
    if use_cache:
        discovery_response = discovery
    else:
        try:
            discovery_response = _call_discover(
                client, url, timeout=_PROBE_TIMEOUT
            )
        except Exception:
            discovery_response = None
    for raw in _raw_findings(discovery_response):
        normalized = _normalize_finding(raw, url, server_name)
        if normalized is not None:
            findings.append(normalized)

    probe_response: Any = None
    try:
        if callable(getattr(client, "call_rpc", None)):
            probe_response = _call_rpc(
                client,
                url,
                "initialize",
                strip_headers=["mcp-session-id"],
                timeout=_PROBE_TIMEOUT,
            )
        else:
            probe_response = _call_discover(
                client,
                url,
                strip_headers=["mcp-session-id"],
                timeout=_PROBE_TIMEOUT,
            )
    except Exception:
        probe_response = None
    for raw in _raw_findings(probe_response):
        normalized = _normalize_finding(raw, url, server_name)
        if normalized is not None:
            findings.append(normalized)

    haystack = " ".join(
        (
            json.dumps(_payload(probe_response), default=str),
            _response_text(probe_response),
        )
    )
    if "Traceback" in haystack:
        findings.append(
            _finding(
                rule_id=_STACK_TRACE_RULE,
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
    client: Any,
    url: str,
    server_name: str,
    *,
    discovery: Any = None,
    discovery_hang: bool = False,
    probe_discover: bool = True,
) -> list[dict[str, Any]]:
    """Detect timeouts or unexpected answers on unadvertised endpoints."""
    findings: list[dict[str, Any]] = []
    timed_out = bool(discovery_hang)
    unexpected_error = False

    if probe_discover and callable(getattr(client, "discover", None)):
        result: Any = None
        try:
            result = _call_discover(
                client,
                url,
                probe_unadvertised=True,
                timeout=_PROBE_TIMEOUT,
            )
        except TimeoutError:
            timed_out = True
        except Exception as exc:
            if _is_timeout_text(exc):
                timed_out = True
        if result is not None and _is_timeout_text(
            _response_error_text(result)
        ):
            timed_out = True
    elif (
        not probe_discover
        and discovery is not None
        and _is_timeout_text(_response_error_text(discovery))
    ):
        timed_out = True

    offending_methods: list[str] = []
    if callable(getattr(client, "call_rpc", None)):
        for method in ("prompts/list", "resources/list"):
            rpc_result: Any = None
            try:
                rpc_result = _call_rpc(
                    client, url, method, timeout=_PROBE_TIMEOUT
                )
            except TimeoutError:
                timed_out = True
                offending_methods.append(method)
                continue
            except Exception as exc:
                if _is_timeout_text(exc):
                    timed_out = True
                    offending_methods.append(method)
                continue
            if rpc_result is None:
                continue
            response, diagnostic = _rpc_parts(rpc_result)
            method_timed_out = False
            if diagnostic is not None and _is_timeout_text(
                _response_error_text(diagnostic)
            ):
                method_timed_out = True
            if response is not None and _is_timeout_text(
                _response_error_text(response)
            ):
                method_timed_out = True
            if method_timed_out:
                timed_out = True
                if method not in offending_methods:
                    offending_methods.append(method)
            code = _rpc_error_code(response)
            if code is not None and code != -32601:
                unexpected_error = True

    if timed_out or unexpected_error:
        message = (
            "Server hung or returned an unexpected error on an "
            "unadvertised endpoint request."
        )
        if offending_methods:
            message = (
                f"{message} Timed out methods: "
                f"{', '.join(offending_methods)}."
            )
        findings.append(
            _finding(
                rule_id="MCP-HTTP-UNADVERTISED-HANG",
                cwe="CWE-400",
                severity="MEDIUM",
                title="Unadvertised endpoint request hangs",
                message=message,
                url=url,
                server_name=server_name,
                remediation=(
                    "Ensure unadvertised endpoints either respond or are "
                    "explicitly rejected."
                ),
            )
        )
    return findings


def _host_attack_value(url: str) -> str:
    """Return the spoofed Host value for DNS-rebinding probes."""
    from urllib.parse import urlsplit

    host = "evil.example"
    try:
        parsed = urlsplit(url)
        port = parsed.port
        scheme = parsed.scheme
    except ValueError:
        return host
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{host}:{port}"


def _send_raw_request(
    client: Any,
    url: str,
    headers: dict[str, str],
    *,
    body: dict[str, Any] | None = None,
    override_host: str | None = None,
) -> Any:
    """POST ``url`` via the client's raw HTTP helper, if available."""
    payload = body if body is not None else {}
    extra: dict[str, Any] = {}
    try:
        raw_request = getattr(client, "raw_request", None)
        if callable(raw_request):
            if _accepts_keyword(raw_request, "timeout"):
                extra["timeout"] = _PROBE_TIMEOUT
            if override_host is not None and _accepts_keyword(
                raw_request, "override_host"
            ):
                return raw_request(
                    url,
                    method="POST",
                    headers={},
                    body=payload,
                    override_host=override_host,
                    **extra,
                )
            return raw_request(
                url,
                method="POST",
                headers=headers,
                body=payload,
                **extra,
            )
        request_fn = getattr(client, "request", None)
        if callable(request_fn):
            if _accepts_keyword(request_fn, "timeout"):
                extra["timeout"] = _PROBE_TIMEOUT
            return request_fn("POST", url, headers=headers, **extra)
        post_fn = getattr(client, "post", None)
        if callable(post_fn):
            if _accepts_keyword(post_fn, "timeout"):
                extra["timeout"] = _PROBE_TIMEOUT
            return post_fn(url, headers=headers, **extra)
    except Exception:
        return None
    return None


def _baseline_initialize(client: Any, url: str) -> Any:
    """Send a spec-compliant initialize POST to validate the endpoint."""
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    return _send_raw_request(client, url, headers, body=_INITIALIZE_BODY)


def _dns_rebinding_probe(
    client: Any,
    url: str,
    server_name: str,
    header_name: str,
    header_value: str,
    rule_id: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Emit a finding when the server accepts an untrusted header value."""
    findings: list[dict[str, Any]] = []
    override_host: str | None = None
    if header_name.lower() == "host":
        # ``override_host`` carries the rebinding hostname without the port;
        # the Host header value itself keeps the port for RFC compliance.
        override_host = header_value.split(":", 1)[0]
    response = _send_raw_request(
        client,
        url,
        {header_name: header_value},
        body=_INITIALIZE_BODY,
        override_host=override_host,
    )
    status_code = _status_code(response)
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
    status = "finding" if findings else "clean"
    return findings, {"status": status, "http_status": status_code}


def run_http_protocol_checks(
    url: str,
    server_name: str,
    client: Any | None = None,
    *,
    probes_out: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run HTTP protocol hygiene checks against ``url`` and return findings."""
    if client is None:
        from mcp_fingerprints.transport import McpHttpClient

        client = McpHttpClient(allow_private_ips=True)

    probes: dict[str, Any] = {
        "origin_check": "skipped",
        "host_check": "skipped",
        "stack_trace_check": "skipped",
        "unadvertised_methods_check": "skipped",
    }

    can_discover = callable(getattr(client, "discover", None))
    discovery: Any = None
    discover_hang = False
    if can_discover:
        try:
            discovery = _call_discover(
                client,
                url,
                probe_unadvertised=True,
                timeout=_PROBE_TIMEOUT,
            )
        except TimeoutError:
            discover_hang = True
        except Exception as exc:
            if _is_timeout_text(exc):
                discover_hang = True
        if discovery is None:
            try:
                discovery = _call_discover(
                    client, url, timeout=_PROBE_TIMEOUT
                )
            except TimeoutError:
                discover_hang = True
            except Exception as exc:
                if _is_timeout_text(exc):
                    discover_hang = True
        if discovery is not None and _is_timeout_text(
            _response_error_text(discovery)
        ):
            discover_hang = True

    findings: list[dict[str, Any]] = []
    findings.extend(
        _check_legacy_protocol(
            client,
            url,
            server_name,
            discovery=discovery,
            use_cache=can_discover,
        )
    )
    stack_findings = _check_stack_trace_leak(
        client,
        url,
        server_name,
        discovery=discovery,
        use_cache=can_discover,
    )
    findings.extend(stack_findings)
    probes["stack_trace_check"] = "finding" if stack_findings else "clean"

    hang_findings = _check_unadvertised_hang(
        client,
        url,
        server_name,
        discovery=discovery,
        discovery_hang=discover_hang,
        probe_discover=False,
    )
    findings.extend(hang_findings)
    probes["unadvertised_methods_check"] = (
        "finding" if hang_findings else "clean"
    )

    baseline_response = _baseline_initialize(client, url)
    baseline_status = _status_code(baseline_response)
    if baseline_status == 200:
        origin_findings, origin_probe = _dns_rebinding_probe(
            client,
            url,
            server_name,
            "Origin",
            "https://evil.example",
            "MCP-HTTP-DNS-REBINDING-ORIGIN",
        )
        findings.extend(origin_findings)
        probes["origin_check"] = origin_probe

        host_findings, host_probe = _dns_rebinding_probe(
            client,
            url,
            server_name,
            "Host",
            _host_attack_value(url),
            "MCP-HTTP-DNS-REBINDING-HOST",
        )
        findings.extend(host_findings)
        probes["host_check"] = host_probe
    else:
        skipped = {"status": "skipped", "http_status": baseline_status}
        probes["origin_check"] = dict(skipped)
        probes["host_check"] = dict(skipped)

    _LAST_PROBES.clear()
    _LAST_PROBES.update(probes)
    if probes_out is not None:
        probes_out.clear()
        probes_out.update(probes)

    return _dedupe_findings(findings)


def _dedupe_findings(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Drop duplicate findings sharing a case-insensitive rule id."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "").upper()
        if rule_id in seen:
            continue
        seen.add(rule_id)
        unique.append(finding)
    return unique


__all__ = ["last_protocol_probes", "run_http_protocol_checks"]
