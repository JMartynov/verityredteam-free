"""ATDD contracts for Verity Free v1.2 Wave 1."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from verity import cli
from verity.cli import (
    _collect_schema_findings,
    _normalize_finding,
    _stdlib_sarif_exporter,
)
from verity.discovery import protocol_checks
from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    TransportType,
)
from verity.reporting.sbom import (
    OWASP_MCP_CATEGORIES,
    enrich_findings_with_owasp,
)


class _Response:
    def __init__(self, status_code: int, text: str = "") -> None:
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.text = text


class _ProtocolClient:
    """Mock client recording raw requests and answering by request kind."""

    def __init__(
        self,
        baseline: _Response,
        origin: _Response,
        host: _Response,
    ) -> None:
        self._baseline = baseline
        self._origin = origin
        self._host = host
        self.calls: list[dict[str, object]] = []

    def discover(self, *_args, **_kwargs):
        return None

    def call_rpc(self, *_args, **_kwargs):
        return None

    def raw_request(self, url, **kwargs):
        headers = kwargs.get("headers") or {}
        lowered = {str(k).lower(): str(v) for k, v in headers.items()}
        kind = "baseline"
        if "origin" in lowered:
            kind = "origin"
        elif kwargs.get("override_host") or "host" in lowered:
            kind = "host"
        self.calls.append(
            {"kind": kind, "url": url, "kwargs": dict(kwargs)}
        )
        if kind == "origin":
            return self._origin
        if kind == "host":
            return self._host
        return self._baseline

    def post(self, url, **kwargs):
        return self.raw_request(url, **kwargs)

    def request(self, method, url, **kwargs):
        return self.raw_request(url, **kwargs)


class _HangingMethodClient(_ProtocolClient):
    def __init__(self, behaviors: dict[str, object]) -> None:
        super().__init__(_Response(403), _Response(403), _Response(403))
        self._behaviors = behaviors

    def call_rpc(self, _url, method, **_kwargs):
        behavior = self._behaviors.get(method)
        if isinstance(behavior, BaseException):
            raise behavior
        return behavior


def test_protocol_probes_require_baseline_initialize_handshake():
    client = _ProtocolClient(_Response(200), _Response(403), _Response(403))
    probes: dict[str, object] = {}
    protocol_checks.run_http_protocol_checks(
        url="https://mcp.example/rpc",
        server_name="demo",
        client=client,
        probes_out=probes,
    )
    assert client.calls
    first = client.calls[0]
    assert first["kind"] == "baseline"
    headers = {
        str(key).lower(): str(value)
        for key, value in (first["kwargs"].get("headers") or {}).items()
    }
    assert headers.get("accept") == "application/json, text/event-stream"
    assert headers.get("content-type") == "application/json"
    assert probes["origin_check"] == {
        "status": "clean",
        "http_status": 403,
    }
    assert probes["host_check"] == {
        "status": "clean",
        "http_status": 403,
    }


@pytest.mark.parametrize("status", [401, 404, 500])
def test_protocol_checks_skip_spoofed_headers_on_baseline_failure(status):
    client = _ProtocolClient(
        _Response(status), _Response(200), _Response(200)
    )
    probes: dict[str, object] = {}
    findings = protocol_checks.run_http_protocol_checks(
        url="https://mcp.example/rpc",
        server_name="demo",
        client=client,
        probes_out=probes,
    )
    assert probes["origin_check"] == {
        "status": "skipped",
        "http_status": status,
    }
    assert probes["host_check"] == {
        "status": "skipped",
        "http_status": status,
    }
    assert not any(
        str(finding.get("rule_id", "")).startswith(
            "MCP-HTTP-DNS-REBINDING"
        )
        for finding in findings
    )


def test_protocol_probes_flag_successful_spoofed_requests():
    client = _ProtocolClient(_Response(200), _Response(200), _Response(200))
    probes: dict[str, object] = {}
    findings = protocol_checks.run_http_protocol_checks(
        url="https://mcp.example/rpc",
        server_name="demo",
        client=client,
        probes_out=probes,
    )
    assert probes["origin_check"] == {
        "status": "finding",
        "http_status": 200,
    }
    assert probes["host_check"] == {
        "status": "finding",
        "http_status": 200,
    }
    rule_ids = {str(finding.get("rule_id")) for finding in findings}
    assert "MCP-HTTP-DNS-REBINDING-ORIGIN" in rule_ids
    assert "MCP-HTTP-DNS-REBINDING-HOST" in rule_ids


def test_unadvertised_hang_names_only_timed_out_method():
    client = _HangingMethodClient(
        {
            "prompts/list": TimeoutError("timed out"),
            "resources/list": {"error": {"code": -32601}},
        }
    )
    findings = protocol_checks.run_http_protocol_checks(
        url="https://mcp.example/rpc",
        server_name="demo",
        client=client,
    )
    hangs = [
        finding
        for finding in findings
        if finding.get("rule_id") == "MCP-HTTP-UNADVERTISED-HANG"
    ]
    assert len(hangs) == 1
    message = str(hangs[0].get("message", ""))
    assert "prompts/list" in message
    assert "resources/list" not in message


def test_unadvertised_hang_names_all_timed_out_methods():
    client = _HangingMethodClient(
        {
            "prompts/list": TimeoutError("timed out"),
            "resources/list": TimeoutError("timed out"),
        }
    )
    findings = protocol_checks.run_http_protocol_checks(
        url="https://mcp.example/rpc",
        server_name="demo",
        client=client,
    )
    hangs = [
        finding
        for finding in findings
        if finding.get("rule_id") == "MCP-HTTP-UNADVERTISED-HANG"
    ]
    assert len(hangs) == 1
    message = str(hangs[0].get("message", ""))
    assert "prompts/list" in message
    assert "resources/list" in message


def _enrich_one(rule_id: str, cwe_id: str) -> dict[str, object]:
    return enrich_findings_with_owasp(
        [{"rule_id": rule_id, "cwe_id": cwe_id}]
    )[0]


def test_cwe_400_maps_to_llm10_unbounded_consumption():
    finding = _enrich_one("MCP-HTTP-UNADVERTISED-HANG", "CWE-400")
    assert finding["owasp_llm_id"] == "LLM10:2025"
    assert "Unbounded Consumption" in str(finding["owasp_category"])


def test_cwe_209_maps_to_llm02_data_leakage():
    finding = _enrich_one("MCP-HTTP-STACK-TRACE-LEAK", "CWE-209")
    assert finding["owasp_llm_id"] == "LLM02:2025"


def test_cwe_306_maps_to_mcp07_without_llm_id():
    finding = _enrich_one(
        "VERITY-MCP-UNAUTHENTICATED-LOOPBACK", "CWE-306"
    )
    assert finding["owasp_mcp_id"] == "MCP07"
    assert finding["owasp_llm_id"] == ""


def test_cwe_1059_maps_to_mcp03_tool_poisoning():
    finding = _enrich_one(
        "VERITY-MCP-TOOL-ANNOTATIONS-MISSING", "CWE-1059"
    )
    assert finding["owasp_mcp_id"] == "MCP03"


def test_official_owasp_mcp_top_10_2025_names():
    categories = OWASP_MCP_CATEGORIES
    assert (
        "Scope Creep" in categories["MCP02"]
        or "Privilege Escalation" in categories["MCP02"]
    )
    assert "Tool Poisoning" in categories["MCP03"]
    assert (
        "Intent Flow Subversion" in categories["MCP06"]
        or "Prompt Injection" in categories["MCP06"]
    )
    assert "Audit" in categories["MCP08"]
    assert "Shadow MCP" in categories["MCP09"]
    assert "Context Injection" in categories["MCP10"]


def test_schema_annotation_finding_uses_canonical_contract(
    monkeypatch, tmp_path
):
    monkeypatch.chdir(tmp_path)
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "my_tool",
                        "description": "noop",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    findings, _ = _collect_schema_findings("schema.json")
    matches = [
        finding
        for finding in findings
        if finding.get("rule_id")
        == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    ]
    assert len(matches) == 1
    finding = matches[0]
    assert finding["title"] == "MCP Tools Missing Safety Annotations"
    assert Path(finding["file_path"]).is_absolute()
    assert finding["affected_tools"] == ["my_tool"]
    assert "vulnerable_tools" not in finding
    assert "snippet" not in finding


class _FakeMatcher:
    def __init__(self, *_args, **_kwargs) -> None:
        pass

    def match_live_capability(self, *_args, **_kwargs):
        return SimpleNamespace(matched=False)

    def match_static_config(self, *_args, **_kwargs):
        return SimpleNamespace(matched=False)


class _FakeVulnEngine:
    @classmethod
    def from_auto(cls, *_args, **_kwargs):
        return cls()

    def query(self, *_args, **_kwargs):
        return SimpleNamespace(vulnerabilities=[])


class _FakeProbeTransport:
    timeout_seconds = 5.0

    def inspect(self, _config):
        return SimpleNamespace(
            is_responsive=True,
            error_message=None,
            server_info={},
            protocol_version="",
            tools=[
                {
                    "name": "my_tool",
                    "description": "noop",
                    "inputSchema": {"type": "object"},
                }
            ],
        )


def test_live_probe_annotation_finding_uses_canonical_contract(
    monkeypatch,
):
    monkeypatch.setattr(
        "verity.discovery.auditor.HybridDiscoveryMatcher",
        _FakeMatcher,
    )
    monkeypatch.setattr(
        "verity.discovery.auditor.VulnerabilityLookupEngine",
        _FakeVulnEngine,
    )
    auditor = ConsolidatedSecurityAuditor(
        transport=_FakeProbeTransport()
    )
    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="demo",
        command="demo-cmd",
        args=(),
        transport_type=TransportType.STDIO,
        config_path="mcp.json",
    )
    record = auditor.audit_server(config, live_probe=True)
    matches = [
        finding
        for finding in record.findings
        if finding.issue_id
        == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    ]
    assert len(matches) == 1
    normalized = _normalize_finding(matches[0])
    assert (
        normalized["title"] == "MCP Tools Missing Safety Annotations"
    )
    assert Path(normalized["file_path"]).is_absolute()
    assert normalized["affected_tools"] == ["my_tool"]
    assert "vulnerable_tools" not in normalized
    assert "snippet" not in normalized


def test_protocol_finding_drops_redundant_cwe_key():
    finding = protocol_checks._finding(
        rule_id="MCP-HTTP-STACK-TRACE-LEAK",
        cwe="CWE-209",
        severity="MEDIUM",
        title="Stack trace",
        message="msg",
        url="http://example",
        server_name="demo",
    )
    assert finding["cwe_id"] == "CWE-209"
    assert "cwe" not in finding


def test_stdlib_sarif_rule_tags_include_owasp_and_cwe():
    report = {
        "findings": [
            {
                "rule_id": "VERITY-SSRF",
                "cwe_id": "CWE-918",
                "severity": "HIGH",
                "title": "SSRF",
                "message": "SSRF",
                "file_path": "mcp.json",
                "line_number": 1,
                "remediation": "allowlist",
                "server_name": "demo",
            }
        ]
    }
    sarif = _stdlib_sarif_exporter(report)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert rules
    tags = rules[0].get("properties", {}).get("tags", [])
    assert "owasp-mcp-top-10:MCP01" in tags
    assert "cwe:CWE-918" in tags


def test_cyclonedx_scanners_vuln_filters_non_vulnerability_findings(
    monkeypatch, capsys
):
    findings = [
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "cwe_id": "",
            "severity": "INFO",
            "title": "Loopback Development Endpoint",
            "message": "loopback",
            "file_path": "mcp.json",
            "line_number": 1,
            "remediation": "",
        },
        {
            "rule_id": "VULN-CVE-2025-0001",
            "cve_id": "CVE-2025-0001",
            "severity": "HIGH",
            "title": "Known vulnerability",
            "message": "vuln",
            "file_path": "mcp.json",
            "line_number": 1,
            "remediation": "upgrade",
        },
    ]

    def fake_collect_scan_data(_args, **_kwargs):
        return findings, {"mcp.json"}, 1.0, []

    monkeypatch.setattr(
        cli, "_collect_scan_data", fake_collect_scan_data
    )
    monkeypatch.setattr(
        "verity.scanner.engine.parse_scanners_arg",
        lambda *_args, **_kwargs: frozenset({"vuln"}),
    )

    exit_code = cli.main(
        ["scan", "--format", "cyclonedx", "--scanners", "vuln"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    vuln_ids = {
        str(entry.get("id"))
        for entry in payload.get("vulnerabilities", [])
    }
    assert "SEC-STATIC-LOOPBACK-DEV" not in vuln_ids
    assert "CVE-2025-0001" in vuln_ids
