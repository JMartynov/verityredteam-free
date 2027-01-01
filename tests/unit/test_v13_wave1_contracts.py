"""ATDD contracts for Verity Free v13 Wave 1."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

from verity import cli
from verity.cli import _normalize_finding
from verity.discovery import protocol_checks
from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    TransportType,
)
from verity.reporting.sbom import _rule_to_owasp
from verity.scanner.engine import parse_scanners_arg

# ---------------------------------------------------------------------------
# P0 Test 5: --scanners all must cover protocol + DAST findings
# ---------------------------------------------------------------------------


def test_t5_parse_scanners_all_covers_protocol_and_dast():
    """--scanners all retains protocol/DAST findings or lists those scanners."""
    scanner_set = parse_scanners_arg("all")
    protocol_dast_added = {"protocol", "dast"} <= set(scanner_set)

    findings = [
        {
            "rule_id": "VERITY-MCP-UNAUTHENTICATED-LOOPBACK",
            "cwe_id": "CWE-306",
            "severity": "HIGH",
        },
        {
            "rule_id": "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
            "cwe_id": "CWE-1059",
            "severity": "MEDIUM",
        },
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "cwe_id": "",
            "severity": "INFO",
        },
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe_id": "CWE-209",
            "severity": "MEDIUM",
            "source": "PROTOCOL",
        },
        {
            "rule_id": "MCP-HTTP-UNADVERTISED-HANG",
            "cwe_id": "CWE-400",
            "severity": "MEDIUM",
            "source": "PROTOCOL",
        },
    ]

    retained = cli._filter_findings_by_scanners(findings, scanner_set)
    retained_ids = {str(f.get("rule_id")) for f in retained}
    all_retained = retained_ids == {
        "VERITY-MCP-UNAUTHENTICATED-LOOPBACK",
        "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
        "SEC-STATIC-LOOPBACK-DEV",
        "MCP-HTTP-STACK-TRACE-LEAK",
        "MCP-HTTP-UNADVERTISED-HANG",
    }

    assert protocol_dast_added or all_retained


def test_t5_cyclonedx_scanners_all_emits_all_three_rules(monkeypatch, capsys):
    """CycloneDX --scanners all must include loopback and annotations rules."""
    findings = [
        {
            "rule_id": "VERITY-MCP-UNAUTHENTICATED-LOOPBACK",
            "cwe_id": "CWE-306",
            "severity": "HIGH",
            "title": "Unauthenticated Loopback MCP Endpoint",
            "message": "loopback unauthenticated",
            "file_path": "mcp.json",
            "line_number": 1,
            "remediation": "require auth",
        },
        {
            "rule_id": "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
            "cwe_id": "CWE-1059",
            "severity": "MEDIUM",
            "title": "MCP Tools Missing Safety Annotations",
            "message": "1 tool(s) missing annotations: my_tool",
            "file_path": "mcp.json",
            "line_number": 1,
            "remediation": "add annotations",
        },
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
    ]

    def fake_collect_scan_data(_args, **_kwargs):
        return findings, {"mcp.json"}, 1.0, []

    monkeypatch.setattr(cli, "_collect_scan_data", fake_collect_scan_data)

    exit_code = cli.main(
        ["scan", "--format", "cyclonedx", "--scanners", "all"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    vuln_ids = {
        str(entry.get("id")) for entry in payload.get("vulnerabilities", [])
    }
    assert "VERITY-MCP-UNAUTHENTICATED-LOOPBACK" in vuln_ids
    assert "VERITY-MCP-TOOL-ANNOTATIONS-MISSING" in vuln_ids
    assert "SEC-STATIC-LOOPBACK-DEV" in vuln_ids


# ---------------------------------------------------------------------------
# P0 E3c: --live-probe --protocol-checks --format cyclonedx --scanners vuln
# ---------------------------------------------------------------------------


def test_e3c_cyclonedx_scanners_vuln_protocol_cwe_findings(
    monkeypatch, capsys
):
    """--scanners vuln includes CWE-bearing protocol findings, excludes INFO."""
    findings = [
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe_id": "CWE-209",
            "severity": "MEDIUM",
            "title": "Stack trace leaked in HTTP response",
            "message": "stack trace",
            "file_path": "https://mcp.example/rpc",
            "line_number": None,
            "source": "PROTOCOL",
        },
        {
            "rule_id": "MCP-HTTP-UNADVERTISED-HANG",
            "cwe_id": "CWE-400",
            "severity": "MEDIUM",
            "title": "Unadvertised endpoint request hangs",
            "message": "hang",
            "file_path": "https://mcp.example/rpc",
            "line_number": None,
            "source": "PROTOCOL",
        },
        {
            "rule_id": "VULN-CVE-2025-0001",
            "cve_id": "CVE-2025-0001",
            "severity": "HIGH",
            "title": "Known vulnerability",
            "message": "vuln",
            "file_path": "mcp.json",
            "line_number": 1,
        },
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "cwe_id": "",
            "severity": "INFO",
            "title": "Loopback Development Endpoint",
            "message": "loopback",
            "file_path": "mcp.json",
            "line_number": 1,
        },
        {
            "rule_id": "MCP-PROTO-LEGACY-STATEFUL",
            "cwe_id": "",
            "severity": "INFO",
            "title": "Legacy stateful MCP protocol version negotiated",
            "message": "legacy",
            "file_path": "https://mcp.example/rpc",
            "line_number": None,
            "source": "PROTOCOL",
        },
    ]

    def fake_collect_scan_data(_args, **_kwargs):
        return findings, {"mcp.json"}, 1.0, []

    monkeypatch.setattr(cli, "_collect_scan_data", fake_collect_scan_data)

    exit_code = cli.main(
        ["scan", "--format", "cyclonedx", "--scanners", "vuln"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    vuln_ids = {
        str(entry.get("id")) for entry in payload.get("vulnerabilities", [])
    }
    assert "MCP-HTTP-STACK-TRACE-LEAK" in vuln_ids
    assert "MCP-HTTP-UNADVERTISED-HANG" in vuln_ids
    assert "CVE-2025-0001" in vuln_ids
    assert "SEC-STATIC-LOOPBACK-DEV" not in vuln_ids
    assert "MCP-PROTO-LEGACY-STATEFUL" not in vuln_ids


# ---------------------------------------------------------------------------
# P1 Test 7: --schema-file vs --live-probe annotation finding parity
# ---------------------------------------------------------------------------


class _FakeMatcher:
    def __init__(self, *_args, **_kwargs):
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
                    "name": "query_db",
                    "description": "Query database",
                    "inputSchema": {"type": "object"},
                }
            ],
        )


def test_t7_schema_file_json_keeps_absolute_path(
    monkeypatch, capsys, tmp_path
):
    """--schema-file output paths must stay absolute (never rewritten to ~/)."""
    home = tmp_path / "home"
    home.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    schema_path = home / "observed_tools.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "query_db",
                        "description": "Query database",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(workspace)

    exit_code = cli.main(
        ["scan", "--schema-file", str(schema_path), "--format", "json"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)

    expected_abs = os.path.abspath(os.path.expanduser(str(schema_path)))
    scanned_files = payload.get("scanned_files") or []
    assert scanned_files
    assert scanned_files[0] == expected_abs

    annotation_findings = [
        f
        for f in payload.get("findings", [])
        if f.get("rule_id") == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    ]
    assert annotation_findings
    for finding in annotation_findings:
        assert finding.get("file_path") == expected_abs


def test_t7_annotations_finding_parity_schema_vs_live(
    monkeypatch, tmp_path
):
    """Schema and live annotation findings must normalize identically."""
    monkeypatch.setattr(
        "verity.discovery.auditor.HybridDiscoveryMatcher", _FakeMatcher
    )
    monkeypatch.setattr(
        "verity.discovery.auditor.VulnerabilityLookupEngine", _FakeVulnEngine
    )

    schema_path = tmp_path / "schema.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "query_db",
                        "description": "Query database",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    schema_findings, _ = cli._collect_schema_findings(
        str(schema_path), toxic_flows=False
    )
    schema_raw = next(
        f
        for f in schema_findings
        if f.get("rule_id") == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    )
    schema_norm = _normalize_finding(schema_raw)

    auditor = ConsolidatedSecurityAuditor(transport=_FakeProbeTransport())
    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="demo",
        command="demo-cmd",
        args=(),
        transport_type=TransportType.STDIO,
        config_path="mcp.json",
    )
    record = auditor.audit_server(config, live_probe=True)
    live_raw = next(
        f
        for f in record.findings
        if f.issue_id == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    )
    live_norm = _normalize_finding(live_raw)

    assert schema_norm["title"] == live_norm["title"]
    assert schema_norm["remediation"] == live_norm["remediation"]
    assert isinstance(schema_norm["line_number"], int)
    assert schema_norm["line_number"] == live_norm["line_number"]
    assert schema_norm["message"] == live_norm["message"]


# ---------------------------------------------------------------------------
# P2: line_number normalization (int | None, never "-")
# ---------------------------------------------------------------------------


def test_protocol_finding_line_number_is_none():
    """Protocol findings must emit None for line_number, never '-'."""
    finding = protocol_checks._finding(
        rule_id="MCP-HTTP-STACK-TRACE-LEAK",
        cwe="CWE-209",
        severity="MEDIUM",
        title="Stack trace",
        message="msg",
        url="http://example",
        server_name="demo",
    )
    assert finding["line_number"] is None


def test_normalize_finding_default_line_number_is_none():
    """_normalize_finding must default a missing line_number to None."""
    normalized = _normalize_finding(
        {
            "rule_id": "X",
            "title": "T",
            "severity": "LOW",
            "message": "m",
            "file_path": "a.json",
        }
    )
    assert normalized["line_number"] is None


def test_normalize_finding_annotations_missing_uses_int_line_one():
    """VERITY-MCP-TOOL-ANNOTATIONS-MISSING always normalizes to int 1."""
    normalized = _normalize_finding(
        {
            "rule_id": "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
            "title": "T",
            "severity": "MEDIUM",
            "message": "m",
            "file_path": "a.json",
        }
    )
    assert isinstance(normalized["line_number"], int)
    assert not isinstance(normalized["line_number"], bool)
    assert normalized["line_number"] == 1


def test_dast_findings_line_number_not_dash():
    """DAST scan findings must never emit a string dash for line_number."""
    raw = [
        {
            "rule_id": "MCP-HTTP-TEST",
            "severity": "HIGH",
            "title": "DAST finding",
            "message": "dast",
        }
    ]
    result = cli._dast_findings_to_scan_findings(raw, "demo", "http://example")
    assert result
    for finding in result:
        assert finding.get("line_number") != "-"
        line = finding.get("line_number")
        assert line is None or (
            isinstance(line, int) and not isinstance(line, bool)
        )


def test_semantic_assist_draft_to_finding_line_number_not_dash():
    """SemanticAssist draft findings must never emit a string dash."""
    from verity.scanner.semantic_assist import _draft_to_finding

    draft = {
        "classification": "MISMATCH",
        "cwe_id": "CWE-1",
        "confidence": 0.9,
        "evidence_span": "evidence text",
        "rationale": "detected",
    }
    source_text = "prefix evidence text suffix"
    finding = _draft_to_finding(draft, source_text, "my_tool")
    assert finding is not None
    assert finding.get("line_number") != "-"
    line = finding.get("line_number")
    assert line is None or (isinstance(line, int) and not isinstance(line, bool))


def test_no_line_number_dash_literal_in_core_modules():
    """Core modules must not contain a literal 'line_number': '-' dict value."""
    root = Path(__file__).resolve().parents[2]
    for rel in (
        "src/verity/discovery/protocol_checks.py",
        "src/verity/cli.py",
        "src/verity/scanner/semantic_assist.py",
    ):
        text = (root / rel).read_text(encoding="utf-8")
        assert '"line_number": "-"' not in text


def test_cli_scan_json_line_number_never_string(monkeypatch, capsys):
    """Scan JSON findings must never serialize line_number as a string."""
    findings = [
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe_id": "CWE-209",
            "severity": "MEDIUM",
            "title": "Stack trace leaked in HTTP response",
            "message": "stack trace",
            "file_path": "https://mcp.example/rpc",
            "line_number": None,
            "source": "PROTOCOL",
        },
        {
            "rule_id": "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
            "cwe_id": "CWE-1059",
            "severity": "MEDIUM",
            "title": "MCP Tools Missing Safety Annotations",
            "message": "1 tool(s) missing annotations: my_tool",
            "file_path": "mcp.json",
            "line_number": 1,
        },
        {
            "rule_id": "SEC-STATIC-SECRET-IN-CONFIG",
            "cwe_id": "CWE-798",
            "severity": "HIGH",
            "title": "Plaintext secret",
            "message": "secret",
            "file_path": "mcp.json",
            "line_number": 4,
        },
    ]

    def fake_collect_scan_data(_args, **_kwargs):
        return findings, {"mcp.json"}, 1.0, []

    monkeypatch.setattr(cli, "_collect_scan_data", fake_collect_scan_data)

    exit_code = cli.main(["scan", "--format", "json"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    for finding in payload.get("findings", []):
        line = finding.get("line_number")
        assert line is None or (
            isinstance(line, int) and not isinstance(line, bool)
        )
        assert not isinstance(line, str)


# ---------------------------------------------------------------------------
# P2: OWASP mappings & E3b SARIF owasp-llm:* tags
# ---------------------------------------------------------------------------


def test_rule_to_owasp_loopback_dev_not_default_fallback():
    """SEC-STATIC-LOOPBACK-DEV must not fall into the MCP04/LLM03 default."""
    mcp_id, llm_id, _category = _rule_to_owasp("SEC-STATIC-LOOPBACK-DEV", "")
    assert mcp_id != "MCP04"
    assert llm_id != "LLM03:2025"


def test_sarif_rule_tags_stack_trace_emits_owasp_llm_and_cwe():
    """SARIF rule tags for CWE-209 include owasp-llm:LLM02 + cwe."""
    tags = cli._sarif_rule_tags(
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe_id": "CWE-209",
            "owasp_mcp_id": "",
        }
    )
    assert "owasp-llm:LLM02:2025" in tags
    assert "cwe:CWE-209" in tags


def test_sarif_rule_tags_hang_emits_owasp_llm_and_cwe():
    """SARIF rule tags for CWE-400 include owasp-llm:LLM10 + cwe."""
    tags = cli._sarif_rule_tags(
        {
            "rule_id": "MCP-HTTP-UNADVERTISED-HANG",
            "cwe_id": "CWE-400",
            "owasp_mcp_id": "",
        }
    )
    assert "owasp-llm:LLM10:2025" in tags
    assert "cwe:CWE-400" in tags


def test_sarif_rule_tags_stack_trace_without_owasp_mcp_key():
    """SARIF rule tags derive owasp-llm even when owasp_mcp_id is omitted."""
    tags = cli._sarif_rule_tags(
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe_id": "CWE-209",
        }
    )
    assert "owasp-llm:LLM02:2025" in tags


def test_t7_schema_file_json_keeps_absolute_path_in_git_workspace(
    monkeypatch, capsys, tmp_path
):
    """--schema-file in a .git workspace must not rewrite paths to ~/."""
    home = tmp_path / "home"
    home.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / ".git").mkdir()
    schema_path = home / "observed_tools.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "query_db",
                        "description": "Query database",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(workspace)

    exit_code = cli.main(
        ["scan", "--schema-file", str(schema_path), "--format", "json"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)

    expected_abs = os.path.abspath(os.path.expanduser(str(schema_path)))
    scanned_files = payload.get("scanned_files") or []
    assert scanned_files
    assert scanned_files[0] == expected_abs

    annotation_findings = [
        f
        for f in payload.get("findings", [])
        if f.get("rule_id") == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    ]
    assert annotation_findings
    for finding in annotation_findings:
        assert finding.get("file_path") == expected_abs
        assert not str(finding.get("file_path", "")).startswith("~")
