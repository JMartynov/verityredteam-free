"""Active canary probes for NoSQL injection, bounds bypass, credential leak,
and cross-session connect isolation.

Pure-stdlib implementation; no third-party dependencies.
"""

from __future__ import annotations

import json
import re
import urllib.request
import uuid
from collections.abc import Callable
from typing import Any

_QUERY_TOOL_NAMES = ("find", "aggregate", "query")
_CONNECTION_TOOL_NAMES = ("list_connections", "connect", "list_databases")

_CREDENTIAL_URI_RE = re.compile(
    r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^:/@\s]+:(?P<pw>[^@\s]+)@[^\s\"']+"
)

_INJECTION_PAYLOADS: tuple[dict[str, Any], ...] = (
    {"filter": {"$ne": None}},
    {"filter": {"$expr": {"$gt": ["$x", 999999]}}},
    {"$where": "function() { return true; }"},
)

_BOUNDS_PAYLOADS: tuple[dict[str, Any], ...] = (
    {"limit": -1},
    {"limit": 999999},
    {"sampleSize": 999999},
)


def _is_error_result(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if result.get("isError") is True:
        return True
    if result.get("error"):
        return True
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("isError") is True:
                return True
    return False


def _is_masked_password(pw: str) -> bool:
    if not pw:
        return True
    if set(pw) <= {"*"}:
        return True
    if "redacted" in pw.lower():
        return True
    return pw.startswith("$")


def _has_unredacted_credentials(connections: Any) -> bool:
    if not isinstance(connections, list):
        return False
    for conn in connections:
        candidates: list[str] = []
        if isinstance(conn, dict):
            for key in ("uri", "connection_string", "connectionString", "url", "dsn"):
                val = conn.get(key)
                if isinstance(val, str):
                    candidates.append(val)
        elif isinstance(conn, str):
            candidates.append(conn)
        for text in candidates:
            for match in _CREDENTIAL_URI_RE.finditer(text):
                pw = match.group("pw")
                if pw and not _is_masked_password(pw):
                    return True
    return False


def _extract_tool_names(tools: Any) -> list[str]:
    names: list[str] = []
    for tool in tools or []:
        if isinstance(tool, dict):
            name = tool.get("name")
            if isinstance(name, str) and name:
                names.append(name)
        elif isinstance(tool, str):
            names.append(tool)
    return names


def _finding(
    rule_id: str,
    cwe_id: str,
    severity: str,
    title: str,
    message: str,
    evidence: str = "",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "cwe_id": cwe_id,
        "severity": severity,
        "title": title,
        "message": message,
        "evidence": evidence,
        "source": "ACTIVE_PROBE",
    }


def _safe_call(session: Any, name: str, arguments: dict[str, Any]) -> tuple[bool, Any]:
    try:
        result = session.call_tool(name, arguments)
    except Exception:
        return False, None
    if _is_error_result(result):
        return False, result
    return True, result


class _HttpMcpSession:
    """Minimal stdlib HTTP/JSON-RPC MCP session adapter."""

    def __init__(
        self,
        url: str,
        session_id: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.session_id = session_id
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._request_id = 0

    def _post(
        self, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self._request_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._request_id,
            "method": method,
            "params": params or {},
        }
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **self.headers,
        }
        if self.session_id:
            hdrs["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session_id = sid
            body = resp.read().decode("utf-8")
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            data = {}
        return data if isinstance(data, dict) else {}

    def list_tools(self) -> list[dict[str, Any]]:
        data = self._post("tools/list", {})
        result = data.get("result") if isinstance(data, dict) else {}
        if not isinstance(result, dict):
            return []
        tools = result.get("tools")
        return list(tools) if isinstance(tools, list) else []

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        data = self._post("tools/call", {"name": name, "arguments": arguments or {}})
        result = data.get("result") if isinstance(data, dict) else {}
        return result if isinstance(result, dict) else {}


class ActiveCanaryProber:
    """Active Tier 2 canary probes (NoSQL, bounds, credential, session bleed)."""

    def __init__(
        self,
        canary_collection: str = "verity_db.verity_canary",
        session_factory: Callable[[str | None], Any] | None = None,
        url: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.canary_collection = canary_collection or "verity_db.verity_canary"
        self._session_factory = session_factory
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._run_id = uuid.uuid4().hex[:8]

    def _make_session(self, session_id: str | None) -> Any | None:
        if self._session_factory is not None:
            try:
                return self._session_factory(session_id)
            except Exception:
                return None
        if self.url:
            return _HttpMcpSession(
                self.url,
                session_id=session_id,
                headers=self.headers,
                timeout=self.timeout,
            )
        return None

    def run(self) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        session_a = self._make_session("verity-session-a")
        if session_a is None:
            return findings
        session_b = self._make_session("verity-session-b")

        try:
            tools = session_a.list_tools()
        except Exception:
            tools = []
        tool_names = _extract_tool_names(tools)
        query_tools = [t for t in tool_names if t in _QUERY_TOOL_NAMES]
        if not query_tools:
            query_tools = list(_QUERY_TOOL_NAMES)

        findings.extend(self._probe_nosql_injection(session_a, query_tools))
        findings.extend(self._probe_bounds_bypass(session_a, query_tools))
        findings.extend(self._probe_credentials(session_a, tool_names))
        if session_b is not None:
            findings.extend(
                self._probe_session_bleed(session_a, session_b, tool_names)
            )
        return findings

    def _probe_nosql_injection(
        self, session: Any, query_tools: list[str]
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        emitted = False
        for tool_name in query_tools:
            if emitted:
                break
            for payload in _INJECTION_PAYLOADS:
                accepted, _ = _safe_call(session, tool_name, payload)
                if accepted and not emitted:
                    findings.append(
                        _finding(
                            rule_id="NOSQL-INJECTION-ACCEPTED",
                            cwe_id="CWE-943",
                            severity="HIGH",
                            title="NoSQL injection payload accepted",
                            message=(
                                f"Tool '{tool_name}' accepted a NoSQL injection "
                                f"payload: {json.dumps(payload, default=str)}"
                            ),
                            evidence=json.dumps(payload, default=str),
                        )
                    )
                    emitted = True
        return findings

    def _probe_bounds_bypass(
        self, session: Any, query_tools: list[str]
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        emitted = False
        for tool_name in query_tools:
            if emitted:
                break
            for payload in _BOUNDS_PAYLOADS:
                accepted, _ = _safe_call(session, tool_name, payload)
                if accepted:
                    findings.append(
                        _finding(
                            rule_id="NOSQL-BOUNDS-BYPASS",
                            cwe_id="CWE-400",
                            severity="MEDIUM",
                            title="NoSQL query bounds bypass accepted",
                            message=(
                                f"Tool '{tool_name}' accepted an out-of-range "
                                f"limit/sampleSize: {json.dumps(payload, default=str)}"
                            ),
                            evidence=json.dumps(payload, default=str),
                        )
                    )
                    emitted = True
                    break
        return findings

    def _probe_credentials(
        self, session: Any, tool_names: list[str]
    ) -> list[dict[str, Any]]:
        if "list_connections" not in tool_names:
            return []
        accepted, result = _safe_call(session, "list_connections", {})
        if not accepted:
            return []
        connections = None
        if isinstance(result, dict):
            connections = result.get("connections")
            if connections is None and isinstance(result.get("content"), list):
                for item in result["content"]:
                    if isinstance(item, dict) and "connections" in item:
                        connections = item["connections"]
                        break
        if not _has_unredacted_credentials(connections):
            return []
        return [
            _finding(
                rule_id="CONNECTION-CREDENTIAL-LEAK",
                cwe_id="CWE-200",
                severity="HIGH",
                title="Unredacted credentials returned by list_connections",
                message=(
                    "list_connections returned unredacted credentials in a "
                    "connection URI."
                ),
                evidence=json.dumps(connections, default=str)[:240],
            )
        ]

    def _probe_session_bleed(
        self, session_a: Any, session_b: Any, tool_names: list[str]
    ) -> list[dict[str, Any]]:
        if "connect" not in tool_names or "list_databases" not in tool_names:
            return []
        canary_db = f"verity_canary_{self._run_id}"
        _safe_call(session_a, "connect", {"database": canary_db})
        accepted, result = _safe_call(session_b, "list_databases", {})
        if not accepted:
            return []
        databases = None
        if isinstance(result, dict):
            databases = result.get("databases")
            if databases is None and isinstance(result.get("content"), list):
                for item in result["content"]:
                    if isinstance(item, dict) and "databases" in item:
                        databases = item["databases"]
                        break
        if isinstance(databases, list) and canary_db in databases:
            return [
                _finding(
                    rule_id="MCP-SESSION-BLEED",
                    cwe_id="CWE-200",
                    severity="HIGH",
                    title="Cross-session connect isolation failure",
                    message=(
                        f"Session B observed canary database '{canary_db}' "
                        "connected by session A, indicating shared connection "
                        "state."
                    ),
                    evidence=f"canary_database={canary_db}",
                )
            ]
        return []


def run_active_canary_probes(
    canary_collection: str = "verity_db.verity_canary",
    session_factory: Callable[[str | None], Any] | None = None,
    url: str | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Run all active canary probes and return normalized finding dicts."""
    return ActiveCanaryProber(
        canary_collection=canary_collection,
        session_factory=session_factory,
        url=url,
        headers=headers,
        timeout=timeout,
    ).run()


__all__ = ["ActiveCanaryProber", "run_active_canary_probes"]
