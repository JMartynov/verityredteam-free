"""ATDD Red contract tests for Wave 1 bundles.

Bundles:
- A (E3): protocol check latency, CWE-400 hang detection, checks_coverage
  per-probe breakdown.
- B: cwe vs cwe_id schema compat across normalizers/renderers.
- E2: LLM07:2025 mis-mapping for auth/session rules.
- F1: --schema-file emits VERITY-MCP-TOOL-ANNOTATIONS-MISSING.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

URL = "http://127.0.0.1:9999/mcp"
SERVER = "srv"


class _FakeHttpClient:
    """Minimal McpHttpClient fake for protocol check tests."""

    def __init__(self, *, call_rpc_response=None, discover_response=None):
        self.discover_calls: list[dict] = []
        self.call_rpc_calls: list[dict] = []
        self.raw_request_calls: list[dict] = []
        self._call_rpc_response = call_rpc_response
        self._discover_response = discover_response

    def discover(
        self,
        url,
        *,
        probe_unadvertised=False,
        strip_headers=None,
        timeout=None,
    ):
        self.discover_calls.append(
            {
                "probe_unadvertised": probe_unadvertised,
                "strip_headers": strip_headers,
                "timeout": timeout,
            }
        )
        if self._discover_response is not None:
            return self._discover_response
        return SimpleNamespace(
            protocol_version="2026-07-28", findings=[], diagnostics=[]
        )

    def call_rpc(self, url, method, *, strip_headers=None):
        self.call_rpc_calls.append({"method": method})
        if self._call_rpc_response is not None:
            return self._call_rpc_response
        return SimpleNamespace(findings=[])

    def raw_request(
        self,
        url,
        *,
        method="POST",
        headers=None,
        body=None,
        override_host=None,
    ):
        self.raw_request_calls.append({"method": method})
        return SimpleNamespace(status_code=400, ok=False)


# ---------------------------------------------------------------------------
# Bundle A — E3 latency, CWE-400, checks_coverage
# ---------------------------------------------------------------------------


def test_protocol_checks_reuses_single_discover_call():
    from verity.discovery.protocol_checks import run_http_protocol_checks

    fake = _FakeHttpClient()
    run_http_protocol_checks(URL, SERVER, client=fake)

    assert len(fake.discover_calls) <= 1, (
        f"discover called {len(fake.discover_calls)} times; expected at most 1"
    )

    unadvertised = [c for c in fake.discover_calls if c["probe_unadvertised"]]
    assert unadvertised, "expected an unadvertised probe discover call"
    for call in unadvertised:
        assert call["timeout"] is not None, "unadvertised probe must set timeout"
        assert call["timeout"] <= 3.0, (
            f"unadvertised probe timeout too high: {call['timeout']}"
        )


def test_check_unadvertised_hang_emits_cwe_400_on_timeout_error_string():
    from verity.discovery.protocol_checks import _check_unadvertised_hang

    discover_response = SimpleNamespace(
        error="timed out waiting for response",
        diagnostics=[],
        findings=[],
    )
    call_rpc_response = {
        "response": None,
        "diagnostic": SimpleNamespace(error="read timeout"),
        "findings": [],
    }
    fake = _FakeHttpClient(
        discover_response=discover_response,
        call_rpc_response=call_rpc_response,
    )

    findings = _check_unadvertised_hang(fake, URL, SERVER)

    hang_findings = [
        f for f in findings if f.get("rule_id") == "MCP-HTTP-UNADVERTISED-HANG"
    ]
    assert hang_findings, (
        "expected MCP-HTTP-UNADVERTISED-HANG from timeout error strings"
    )
    assert hang_findings[0].get("cwe_id") == "CWE-400"


def test_check_unadvertised_hang_emits_cwe_400_on_non_32601_response():
    from verity.discovery.protocol_checks import _check_unadvertised_hang

    call_rpc_response = {
        "response": {
            "jsonrpc": "2.0",
            "error": {"code": -32603, "message": "Internal error"},
        },
        "diagnostic": None,
        "findings": [],
    }
    fake = _FakeHttpClient(call_rpc_response=call_rpc_response)

    findings = _check_unadvertised_hang(fake, URL, SERVER)

    hang_findings = [
        f for f in findings if f.get("rule_id") == "MCP-HTTP-UNADVERTISED-HANG"
    ]
    assert hang_findings, (
        "non-32601 JSON-RPC response on unadvertised method must emit finding"
    )
    assert hang_findings[0].get("cwe_id") == "CWE-400"


def test_checks_coverage_includes_protocol_probes_breakdown():
    from verity.cli import _build_checks_coverage

    args = SimpleNamespace(
        live_probe=True,
        active_probe=False,
        canary_collection=None,
        protocol_checks=True,
    )
    coverage = _build_checks_coverage(args, protocol_checks_executed=True)

    assert "protocol_probes" in coverage, (
        "checks_coverage must expose a protocol_probes breakdown"
    )
    probes = coverage["protocol_probes"]
    expected = {
        "origin_check",
        "host_check",
        "stack_trace_check",
        "unadvertised_methods_check",
    }
    missing = expected - set(probes)
    assert not missing, f"protocol_probes missing keys: {missing}"


# ---------------------------------------------------------------------------
# Bundle B — cwe vs cwe_id schema compat
# ---------------------------------------------------------------------------


def test_protocol_checks_finding_emits_both_cwe_and_cwe_id():
    from verity.discovery.protocol_checks import _finding

    finding = _finding(
        "MCP-HTTP-STACK-TRACE-LEAK",
        "CWE-209",
        "MEDIUM",
        "t",
        "m",
        URL,
        SERVER,
    )
    assert finding.get("cwe_id") == "CWE-209"


def test_normalize_finding_preserves_cwe_only_field():
    from verity.cli import _normalize_finding

    finding = _normalize_finding(
        {
            "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
            "cwe": "CWE-209",
            "severity": "MEDIUM",
            "title": "t",
            "message": "m",
        }
    )
    assert finding.get("cwe_id") == "CWE-209"


def test_sbom_preserves_cwe_only_finding():
    from verity.reporting.sbom import (
        _cyclonedx_vulns,
        enrich_findings_with_owasp,
    )

    finding = {
        "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
        "cwe": "CWE-209",
        "severity": "MEDIUM",
    }
    vulns = _cyclonedx_vulns([finding])
    assert vulns, "expected a CycloneDX vulnerability entry"
    cwes = vulns[0].get("cwes") or []
    assert "209" in str(cwes), f"CWE-209 must be preserved; got {cwes}"

    enriched = enrich_findings_with_owasp([{"rule_id": "CUSTOM", "cwe": "CWE-400"}])
    assert enriched[0].get("owasp_mcp_id") == ""
    assert enriched[0].get("owasp_llm_id") == "LLM10:2025"


def test_html_and_markdown_renderers_preserve_cwe_only_finding():
    from verity.reporting.html import render_scan_html
    from verity.reporting.markdown import render_scan_markdown

    finding = {
        "severity": "MEDIUM",
        "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
        "cwe": "CWE-209",
        "title": "Stack trace leak",
        "message": "Stack trace showed in response.",
        "file_path": "server.py",
        "line_number": 1,
        "remediation": "Fix it.",
    }
    report = {
        "summary": {
            "scanned_files_count": 1,
            "total_findings": 1,
            "scan_duration_ms": 0.0,
            "severity_counts": {"MEDIUM": 1},
        },
        "findings": [finding],
    }

    html_out = render_scan_html(report)
    md_out = render_scan_markdown(report)

    assert "CWE-209" in html_out, "HTML renderer must preserve CWE-209"
    assert "CWE-209" in md_out, "Markdown renderer must preserve CWE-209"


# ---------------------------------------------------------------------------
# Bundle E2 — LLM07:2025 mis-mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule_id,cwe_id",
    [
        ("VERITY-MCP-UNAUTHENTICATED-LOOPBACK", "CWE-306"),
        ("MCP-HTTP-SESSION-BLEED", "CWE-287"),
        ("MCP-HTTP-DNS-REBINDING-ORIGIN", "CWE-346"),
    ],
)
def test_rule_to_owasp_does_not_map_auth_or_session_to_llm07(rule_id, cwe_id):
    from verity.reporting.sbom import _rule_to_owasp

    mcp_id, llm_id, _ = _rule_to_owasp(rule_id, cwe_id)
    assert mcp_id == "MCP07"
    assert llm_id == "", f"{rule_id}/{cwe_id} must not map to {llm_id!r}"


# ---------------------------------------------------------------------------
# Bundle F1 — --schema-file emits tool-annotations-missing
# ---------------------------------------------------------------------------


def test_collect_schema_findings_emits_tool_annotations_missing(tmp_path):
    from verity.cli import _collect_schema_findings

    schema_payload = {
        "tools": [
            {
                "name": "alpha",
                "description": "no ann",
                "inputSchema": {"type": "object"},
            },
            {
                "name": "beta",
                "description": "also no ann",
                "inputSchema": {"type": "object"},
            },
        ]
    }
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(schema_payload), encoding="utf-8")

    findings, _ = _collect_schema_findings(str(schema_path))

    annotation_findings = [
        f
        for f in findings
        if f.get("rule_id") == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    ]
    assert annotation_findings, (
        "schema file scan must emit VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
    )

    finding = annotation_findings[0]
    assert finding.get("cwe_id") == "CWE-1059"
    assert finding.get("severity") == "LOW"

    haystack = " ".join(
        str(finding.get(key) or "")
        for key in ("message", "title", "evidence", "snippet")
    )
    haystack += " " + str(finding.get("vulnerable_tools") or "")
    haystack += " " + str(finding.get("affected_tools") or "")
    assert "alpha" in haystack
    assert "beta" in haystack
