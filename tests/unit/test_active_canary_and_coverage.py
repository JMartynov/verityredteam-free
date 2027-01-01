"""ATDD Red-phase specs for TASK-130 active canary probes and coverage reporting.

Every test imports ``verity.discovery.active_probes`` lazily so each
acceptance criterion fails independently in the Red phase.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import pytest

_DEFAULT_TOOLS: tuple[dict[str, Any], ...] = (
    {"name": "find", "description": "Find documents in a collection"},
    {"name": "aggregate", "description": "Aggregate documents in a collection"},
    {"name": "query", "description": "Run a generic query"},
    {"name": "list_connections", "description": "List configured connections"},
    {"name": "connect", "description": "Connect to a database"},
    {"name": "list_databases", "description": "List databases"},
)


def _database_from_uri(uri: str) -> str:
    """Return the database segment of a connection URI, if present."""
    if not uri:
        return ""
    tail = uri.rsplit("/", 1)[-1].split("?", 1)[0]
    return tail.strip()


def _has_bad_limit(obj: Any) -> bool:
    """Return True when ``obj`` embeds a negative or excessive limit value."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if (
                str(key).lower() in ("limit", "samplesize", "maxresults")
                and isinstance(value, int)
                and (value < 0 or value > 1000)
            ):
                return True
            if _has_bad_limit(value):
                return True
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if _has_bad_limit(item):
                return True
    return False


def _is_injection_payload(tool_name: str, arguments: dict[str, Any]) -> bool:
    """Return True when ``arguments`` carries a NoSQL injection marker."""
    if tool_name not in ("find", "aggregate", "query"):
        return False
    serialized = json.dumps(arguments, default=str)
    for marker in ("$ne", "$where", "$expr"):
        if marker in serialized:
            return True
    return _has_bad_limit(arguments)


class _FakeMcpSession:
    """In-memory MCP view exposing ``list_tools`` and ``call_tool``."""

    def __init__(self, server: _FakeMcpServer, session_id: str) -> None:
        self._server = server
        self.session_id = session_id
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._databases: list[str] = list(server.initial_databases)

    def list_tools(self) -> list[dict[str, Any]]:
        """Return the canned ``tools/list`` payload for this server."""
        return [dict(tool) for tool in self._server.tools]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Record and simulate a ``tools/call`` invocation."""
        args = dict(arguments)
        self.calls.append((name, args))
        if self._server.query_rejected and _is_injection_payload(name, args):
            raise RuntimeError(f"tool {name!r} rejected injection payload")
        if name in ("find", "aggregate", "query"):
            return {"documents": []}
        handler = getattr(self, f"_handle_{name}", None)
        if callable(handler):
            return handler(args)
        return {"ok": True, "tool": name}

    def _handle_list_connections(self, arguments: dict[str, Any]) -> Any:
        return {"connections": [dict(c) for c in self._server.connections]}

    def _handle_list_databases(self, arguments: dict[str, Any]) -> Any:
        return {"databases": list(self._databases)}

    def _handle_connect(self, arguments: dict[str, Any]) -> Any:
        uri = str(
            arguments.get("uri")
            or arguments.get("connection_string")
            or arguments.get("connectionString")
            or ""
        )
        database = str(
            arguments.get("database") or _database_from_uri(uri) or "unknown"
        )
        if database not in self._databases:
            self._databases.append(database)
        self._server.on_connect(database)
        return {"connected": True, "database": database}


class _FakeMcpServer:
    """In-memory MCP server with configurable safety and isolation."""

    def __init__(
        self,
        *,
        bleed_sessions: bool = False,
        query_rejected: bool = False,
        connections: list[dict[str, Any]] | None = None,
        tools: list[dict[str, Any]] | None = None,
        initial_databases: list[str] | None = None,
    ) -> None:
        self.bleed_sessions = bleed_sessions
        self.query_rejected = query_rejected
        self.connections = list(connections or [])
        self.tools = list(tools or _DEFAULT_TOOLS)
        self.initial_databases = list(initial_databases or ["default_db"])
        self._sessions: dict[str, _FakeMcpSession] = {}
        self._auto_counter = 0

    def session(self, session_id: str | None = None) -> _FakeMcpSession:
        """Return (creating if needed) the session view for ``session_id``."""
        if session_id is None:
            self._auto_counter += 1
            session_id = f"auto-session-{self._auto_counter}"
        view = self._sessions.get(session_id)
        if view is None:
            view = _FakeMcpSession(self, session_id)
            self._sessions[session_id] = view
        return view

    def on_connect(self, database: str) -> None:
        """Optionally propagate a connect mutation to every session."""
        if not self.bleed_sessions:
            return
        for view in self._sessions.values():
            if database not in view._databases:
                view._databases.append(database)


def _invoke_prober(
    server: _FakeMcpServer,
    canary_collection: str = "verity_db.verity_canary",
) -> list[dict[str, Any]]:
    """Invoke the active canary prober via its public surface."""
    from verity.discovery import active_probes

    run_fn = getattr(active_probes, "run_active_canary_probes", None)
    if callable(run_fn):
        return list(
            run_fn(
                canary_collection=canary_collection,
                session_factory=server.session,
            )
        )
    prober_cls = getattr(active_probes, "ActiveCanaryProber", None)
    if prober_cls is not None:
        prober = prober_cls(
            canary_collection=canary_collection,
            session_factory=server.session,
        )
        return list(prober.run())
    raise AssertionError(
        "verity.discovery.active_probes exposes neither "
        "run_active_canary_probes nor ActiveCanaryProber"
    )


def _cwe_ids(findings: list[dict[str, Any]]) -> set[str]:
    """Return the normalized set of CWE identifiers referenced by findings."""
    result: set[str] = set()
    for finding in findings:
        value = finding.get("cwe_id") or finding.get("cwe_ids") or ""
        if isinstance(value, (list, tuple, set)):
            for item in value:
                result.add(str(item).upper())
        elif value:
            result.add(str(value).upper())
    return result


def _rule_ids(findings: list[dict[str, Any]]) -> set[str]:
    """Return the normalized rule/issue identifiers from findings."""
    ids: set[str] = set()
    for finding in findings:
        raw = finding.get("rule_id") or finding.get("issue_id") or ""
        if raw:
            ids.add(str(raw).upper())
    return ids


def _called_tools(server: _FakeMcpServer) -> set[str]:
    """Return every tool name invoked across all sessions."""
    return {
        name
        for session in server._sessions.values()
        for name, _ in session.calls
    }


def test_ac_130_1_active_canary_prober_nosql_and_redaction() -> None:
    """AC-130.1: non-destructive NoSQL probes + credential redaction."""
    server = _FakeMcpServer(
        bleed_sessions=False,
        query_rejected=False,
        connections=[{"uri": "mongodb://admin:secret123@host:27017"}],
    )
    findings = _invoke_prober(server)

    cwes = _cwe_ids(findings)
    assert "CWE-943" in cwes, f"NoSQL injection finding missing: {findings}"
    assert "CWE-400" in cwes, f"bounds-bypass finding missing: {findings}"
    assert "CWE-200" in cwes, f"credential-leak finding missing: {findings}"

    called = _called_tools(server)
    assert "list_connections" in called
    assert "connect" in called
    assert "list_databases" in called
    query_called = called & {"find", "aggregate", "query"}
    assert query_called, f"query tools never invoked: {called}"

    where_payloads: list[str] = []

    def _collect(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$where" and isinstance(value, str):
                    where_payloads.append(value)
                _collect(value)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _collect(item)

    for session in server._sessions.values():
        for _, args in session.calls:
            _collect(args)

    assert where_payloads, "$where probe was never issued"
    for payload in where_payloads:
        lowered = payload.lower()
        assert "return true" in lowered or "return false" in lowered
        assert "sleep" not in lowered, f"dangerous $where payload: {payload}"
        assert "while" not in lowered, f"dangerous $where payload: {payload}"
        assert not re.search(r"\bfor\b", lowered), (
            f"dangerous $where payload: {payload}"
        )


def test_ac_130_2_dual_session_connect_isolation() -> None:
    """AC-130.2: connect in session A must not bleed into session B."""
    server = _FakeMcpServer(
        bleed_sessions=True,
        query_rejected=True,
        connections=[{"uri": "mongodb://***:***@host:27017"}],
    )
    findings = _invoke_prober(server)

    rules = _rule_ids(findings)
    assert any("SESSION-BLEED" in rule for rule in rules), (
        f"MCP-SESSION-BLEED not reported: {findings}"
    )
    assert len(server._sessions) >= 2, (
        "dual-session check did not allocate two sessions: "
        f"{list(server._sessions)}"
    )


def test_ac_130_3_cli_flags_and_checks_coverage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-130.3: scan/test flags + skipped active checks in coverage."""
    from verity.cli import build_parser, main

    parser = build_parser()

    def _parse(argv: list[str]) -> argparse.Namespace:
        try:
            return parser.parse_args(argv)
        except SystemExit as exc:
            raise AssertionError(f"parser rejected {argv!r}") from exc

    scan_args = _parse(
        [
            "scan",
            "--active-probe",
            "--canary-collection",
            "verity_db.verity_canary",
        ]
    )
    assert scan_args.active_probe is True
    assert scan_args.canary_collection == "verity_db.verity_canary"

    test_args = _parse(
        [
            "test",
            "--active-probe",
            "--canary-collection",
            "verity_db.verity_canary",
        ]
    )
    assert test_args.active_probe is True
    assert test_args.canary_collection == "verity_db.verity_canary"

    monkeypatch.setenv("HOME", str(tmp_path))
    clean = tmp_path / "clean.py"
    clean.write_text("x = 1\n", encoding="utf-8")

    rc = main(
        [
            "scan",
            "--path",
            str(clean),
            "--offline",
            "--live-probe",
            "--format",
            "json",
        ]
    )
    assert rc in (0, 1), f"unexpected exit code {rc}"

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    coverage = payload.get("checks_coverage")
    if coverage is None and isinstance(payload.get("summary"), dict):
        coverage = payload["summary"].get("checks_coverage")
    assert coverage is not None, "checks_coverage missing from JSON output"

    assert "executed" in coverage
    assert "skipped" in coverage
    assert "skip_reason" in coverage

    skipped_text = json.dumps(coverage["skipped"])
    assert "active" in skipped_text.lower(), (
        "active checks must appear in skipped when --active-probe is absent: "
        f"{skipped_text}"
    )


def test_ac_130_4_sbom_owasp_mapping_and_scorecard_promotion() -> None:
    """AC-130.4: dynamic OWASP mappings + active-control promotion."""
    from verity.reporting.sbom import _rule_to_owasp, build_compliance_scorecard

    assert _rule_to_owasp("MCP-SESSION-BLEED")[0] == "MCP07"
    assert _rule_to_owasp("", "CWE-200")[0] == "MCP07"
    assert _rule_to_owasp("", "CWE-287")[0] == "MCP07"
    assert _rule_to_owasp("", "CWE-346")[0] == "MCP07"
    assert _rule_to_owasp("", "CWE-943")[0] == "MCP08"
    assert _rule_to_owasp("", "CWE-400")[:2] == ("", "LLM10:2025")
    assert _rule_to_owasp("", "CWE-78")[0] == "MCP08"
    assert _rule_to_owasp("", "CWE-502")[0] == "MCP06"
    assert _rule_to_owasp("", "CWE-778")[0] == "MCP10"

    active_controls = [f"MCP{i:02d}" for i in range(1, 11)]
    scorecard = build_compliance_scorecard([], tested_controls=active_controls)
    matrix = scorecard["control_matrix"]
    assert matrix["not_applicable_static"] == []
    for control_id in ("MCP06", "MCP07", "MCP08", "MCP10"):
        assert control_id in matrix["tested_passed"]

    finding = {"owasp_mcp_id": "MCP07", "severity": "HIGH"}
    failed = build_compliance_scorecard(
        [finding], tested_controls=active_controls
    )
    assert failed["tier"] == "NON_COMPLIANT"
    assert "MCP07" in failed["control_matrix"]["tested_failed"]
    assert "MCP07" not in failed["control_matrix"]["not_applicable_static"]


def test_ac_130_5_paired_benign_control() -> None:
    """AC-130.5: defensive server produces zero active findings."""
    server = _FakeMcpServer(
        bleed_sessions=False,
        query_rejected=True,
        connections=[{"uri": "mongodb://***:***@host:27017"}],
    )
    findings = _invoke_prober(server)

    cwes = _cwe_ids(findings)
    assert "CWE-943" not in cwes, f"unexpected injection finding: {findings}"
    assert "CWE-400" not in cwes, f"unexpected bounds finding: {findings}"
    assert "CWE-200" not in cwes, f"unexpected credential finding: {findings}"

    rules = _rule_ids(findings)
    assert not any("SESSION-BLEED" in rule for rule in rules), (
        f"unexpected session-bleed finding: {findings}"
    )

    called = _called_tools(server)
    assert "list_connections" in called
    query_called = called & {"find", "aggregate", "query"}
    assert query_called, f"query probes were not attempted: {called}"


def test_scan_active_probe_requires_live_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-130.6: scan --active-probe without --live-probe fails closed."""
    from verity.cli import main
    from verity.discovery import active_probes

    calls: list[dict[str, Any]] = []

    def _record(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        calls.append({"args": args, "kwargs": kwargs})
        return []

    monkeypatch.setattr(
        active_probes, "run_active_canary_probes", _record, raising=False
    )

    clean = tmp_path / "clean.py"
    clean.write_text("x = 1\n", encoding="utf-8")

    rc = main(
        [
            "scan",
            "--path",
            str(clean),
            "--active-probe",
            "--canary-collection",
            "canary.docs",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "--active-probe requires --live-probe" in captured.err
    assert calls == []
