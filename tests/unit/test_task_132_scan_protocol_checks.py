"""ATDD tests for TASK-132 scan protocol checks and coverage reporting."""

from __future__ import annotations

import argparse
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp_fingerprints.transport.contract import (
    DiscoveryResult,
    HttpExchangeDiagnostic,
)

MCP_URL = "http://127.0.0.1:8765/mcp"
LEGACY_PROTOCOL_VERSION = "2025-03-26"
CURRENT_PROTOCOL_VERSION = "2026-07-28"

STACK_TRACE_RULE = "MCP-HTTP-STACK-TRACE-LEAK"
UNADVERTISED_HANG_RULE = "MCP-HTTP-UNADVERTISED-HANG"
DNS_ORIGIN_RULE = "MCP-HTTP-DNS-REBINDING-ORIGIN"
DNS_HOST_RULE = "MCP-HTTP-DNS-REBINDING-HOST"
LEGACY_STATEFUL_RULE = "MCP-PROTO-LEGACY-STATEFUL"

TARGET_RULES = {
    STACK_TRACE_RULE,
    UNADVERTISED_HANG_RULE,
    DNS_ORIGIN_RULE,
    DNS_HOST_RULE,
    LEGACY_STATEFUL_RULE,
}


class FakeHttpError(RuntimeError):
    """Raised by fake responses when ``raise_for_status`` is called."""


class FakeResponse(dict):
    """Minimal HTTP-like response supporting mapping and attribute access."""

    def __init__(
        self,
        status_code: int,
        payload: dict[str, Any] | None = None,
    ) -> None:
        payload = dict(payload or {})
        super().__init__(payload)
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.text = json.dumps(payload)
        self._payload = payload

    def json(self) -> dict[str, Any]:
        """Return the response payload as a dict."""
        return dict(self._payload)

    def raise_for_status(self) -> None:
        """Raise when the response is not successful."""
        if not self.ok:
            raise FakeHttpError(f"HTTP {self.status_code}")


class FakeMcpHttpClient:
    """Deterministic stand-in for ``McpHttpClient``."""

    def __init__(
        self,
        *,
        protocol_version: str = CURRENT_PROTOCOL_VERSION,
        stack_trace_leak: bool = False,
        unadvertised_hangs: bool = False,
        origin_status: int = 403,
        host_status: int = 403,
    ) -> None:
        self.protocol_version = protocol_version
        self.stack_trace_leak = stack_trace_leak
        self.unadvertised_hangs = unadvertised_hangs
        self.origin_status = origin_status
        self.host_status = host_status
        self.calls: list[dict[str, Any]] = []

    def _record(self, name: str, **kwargs: Any) -> None:
        self.calls.append({"name": name, **kwargs})

    @staticmethod
    def _extract_headers(kwargs: dict[str, Any]) -> dict[str, Any]:
        headers: dict[str, Any] = {}
        for key, value in kwargs.items():
            if "header" in key.lower() and isinstance(value, dict):
                headers.update(value)
        return headers

    @staticmethod
    def _has_header(headers: dict[str, Any], name: str) -> bool:
        return any(str(key).lower() == name.lower() for key in headers)

    @staticmethod
    def _strips_session(kwargs: dict[str, Any]) -> bool:
        for key, value in kwargs.items():
            if "strip" not in key.lower():
                continue
            if isinstance(value, str) and value.lower() == "mcp-session-id":
                return True
            if isinstance(value, (list, tuple, set)) and any(
                str(item).lower() == "mcp-session-id" for item in value
            ):
                return True
        return False

    def _dns_response(
        self,
        kwargs: dict[str, Any],
    ) -> FakeResponse | None:
        headers = self._extract_headers(kwargs)
        lower_keys = {str(key).lower() for key in kwargs}
        if self._has_header(headers, "origin") or "origin" in lower_keys:
            return FakeResponse(
                self.origin_status,
                {"ok": self.origin_status < 300},
            )
        if self._has_header(headers, "host") or "host" in lower_keys:
            return FakeResponse(
                self.host_status,
                {"ok": self.host_status < 300},
            )
        return None

    def call_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> FakeResponse:
        self._record(
            "call_rpc",
            rpc_method=method,
            params=params,
            args=args,
            kwargs=kwargs,
        )
        dns = self._dns_response(kwargs)
        if dns is not None:
            return dns
        if method in ("prompts/list", "resources/list") and self.unadvertised_hangs:
            raise TimeoutError(f"{method} timed out")
        if self.stack_trace_leak and self._strips_session(kwargs):
            trace = (
                "Traceback (most recent call last):\n"
                '  File "x.py", line 1\n'
                "RuntimeError: boom"
            )
            return FakeResponse(
                200,
                {"result": {}, "traceback": trace, "error": trace},
            )
        return FakeResponse(200, {"result": {"ok": True}})

    def discover(
        self,
        *args: Any,
        probe_unadvertised: bool = False,
        **kwargs: Any,
    ) -> FakeResponse:
        self._record(
            "discover",
            args=args,
            probe_unadvertised=probe_unadvertised,
            kwargs=kwargs,
        )
        dns = self._dns_response(kwargs)
        if dns is not None:
            return dns
        if probe_unadvertised and self.unadvertised_hangs:
            raise TimeoutError("unadvertised endpoint timed out")
        if self.stack_trace_leak and self._strips_session(kwargs):
            trace = (
                "Traceback (most recent call last):\n"
                "RuntimeError: boom"
            )
            return FakeResponse(200, {"traceback": trace})
        return FakeResponse(
            200,
            {
                "protocol_version": self.protocol_version,
                "tools": [],
            },
        )

    def request(
        self,
        http_method: str,
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> FakeResponse:
        self._record(
            "request",
            http_method=http_method,
            url=url,
            args=args,
            kwargs=kwargs,
        )
        dns = self._dns_response(kwargs)
        if dns is not None:
            return dns
        return FakeResponse(200, {"ok": True})

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        return self.request("POST", url, **kwargs)

    def send_request(self, *args: Any, **kwargs: Any) -> FakeResponse:
        return self.request(*args, **kwargs)


def _rule_ids(findings: list[dict[str, Any]]) -> set[str]:
    return {
        str(finding.get("rule_id", "")).upper()
        for finding in findings
        if finding.get("rule_id")
    }


def _cwe_ids(findings: list[dict[str, Any]]) -> set[str]:
    result: set[str] = set()
    for finding in findings:
        value = finding.get("cwe") or finding.get("cwe_id") or ""
        if isinstance(value, (list, tuple, set)):
            result.update(str(item).upper() for item in value)
        elif value:
            result.add(str(value).upper())
    return result


def _run_protocol_checks(
    client: FakeMcpHttpClient,
) -> list[dict[str, Any]]:
    from verity.discovery.protocol_checks import run_http_protocol_checks

    return list(
        run_http_protocol_checks(
            url=MCP_URL,
            server_name="remote",
            client=client,
        )
    )


def test_run_http_protocol_checks_reports_all_vulnerable_rules() -> None:
    """A vulnerable server triggers all protocol checks."""
    client = FakeMcpHttpClient(
        protocol_version=LEGACY_PROTOCOL_VERSION,
        stack_trace_leak=True,
        unadvertised_hangs=True,
        origin_status=200,
        host_status=200,
    )
    findings = _run_protocol_checks(client)
    rules = _rule_ids(findings)
    for rule in TARGET_RULES:
        assert rule in rules, f"missing {rule}: {findings}"
    cwes = _cwe_ids(findings)
    assert "CWE-209" in cwes
    assert "CWE-400" in cwes
    assert "CWE-346" in cwes


def test_run_http_protocol_checks_clean_server_emits_no_target_rules() -> None:
    """A strict current-protocol server produces no target findings."""
    client = FakeMcpHttpClient(
        protocol_version=CURRENT_PROTOCOL_VERSION,
        stack_trace_leak=False,
        unadvertised_hangs=False,
        origin_status=403,
        host_status=403,
    )
    findings = _run_protocol_checks(client)
    assert not (_rule_ids(findings) & TARGET_RULES), findings


def test_run_http_protocol_checks_legacy_protocol_is_info_severity() -> None:
    """Legacy protocol versions are reported as INFO findings."""
    client = FakeMcpHttpClient(
        protocol_version=LEGACY_PROTOCOL_VERSION,
        stack_trace_leak=False,
        unadvertised_hangs=False,
        origin_status=403,
        host_status=403,
    )
    findings = _run_protocol_checks(client)
    legacy = [
        finding
        for finding in findings
        if finding.get("rule_id") == LEGACY_STATEFUL_RULE
    ]
    assert legacy, findings
    assert str(legacy[0].get("severity", "")).upper() == "INFO"


def test_run_http_protocol_checks_reports_only_accepted_dns_probe() -> None:
    """Only the accepted DNS rebinding probe yields a finding."""
    client = FakeMcpHttpClient(
        protocol_version=CURRENT_PROTOCOL_VERSION,
        stack_trace_leak=False,
        unadvertised_hangs=False,
        origin_status=200,
        host_status=403,
    )
    findings = _run_protocol_checks(client)
    rules = _rule_ids(findings)
    assert DNS_ORIGIN_RULE in rules
    assert DNS_HOST_RULE not in rules


def test_run_http_protocol_checks_uses_mcp_http_client_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default client is constructed from ``McpHttpClient``."""
    from verity.discovery import protocol_checks

    created: list[FakeMcpHttpClient] = []

    class TrackingFakeMcpHttpClient(FakeMcpHttpClient):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(
                protocol_version=CURRENT_PROTOCOL_VERSION,
                stack_trace_leak=False,
                unadvertised_hangs=False,
                origin_status=403,
                host_status=403,
            )
            created.append(self)

    transport_module = types.ModuleType("mcp_fingerprints.transport")
    transport_module.McpHttpClient = (  # type: ignore[attr-defined]
        TrackingFakeMcpHttpClient
    )
    package_module = types.ModuleType("mcp_fingerprints")
    package_module.transport = transport_module  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "mcp_fingerprints.transport", transport_module
    )
    monkeypatch.setitem(sys.modules, "mcp_fingerprints", package_module)
    if hasattr(protocol_checks, "McpHttpClient"):
        monkeypatch.setattr(
            protocol_checks,
            "McpHttpClient",
            TrackingFakeMcpHttpClient,
        )

    findings = protocol_checks.run_http_protocol_checks(
        url=MCP_URL,
        server_name="remote",
    )
    assert created, "McpHttpClient was not constructed"
    assert isinstance(findings, list)


def _install_fake_dast_prober(
    monkeypatch: pytest.MonkeyPatch,
    findings: list[dict[str, Any]] | None = None,
) -> None:
    """Replace ``HttpDastProber`` with a deterministic fake."""
    findings = list(findings or [])

    class FakeHttpDastProber:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def probe(
            self,
            *args: Any,
            **kwargs: Any,
        ) -> list[dict[str, Any]]:
            return list(findings)

        run = probe
        scan = probe
        execute = probe
        analyze = probe

    for name, module in list(sys.modules.items()):
        if name.startswith("verity") and hasattr(module, "HttpDastProber"):
            monkeypatch.setattr(
                module, "HttpDastProber", FakeHttpDastProber
            )

    probe_module = types.ModuleType("mcp_vulnerabilities.probe")
    probe_module.HttpDastProber = (  # type: ignore[attr-defined]
        FakeHttpDastProber
    )
    package_module = types.ModuleType("mcp_vulnerabilities")
    package_module.probe = probe_module  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "mcp_vulnerabilities.probe", probe_module
    )
    monkeypatch.setitem(sys.modules, "mcp_vulnerabilities", package_module)


def _patch_protocol_checks(
    monkeypatch: pytest.MonkeyPatch,
    fake: Any,
) -> None:
    """Patch ``run_http_protocol_checks`` wherever it may be imported."""
    from verity import cli
    from verity.discovery import protocol_checks

    monkeypatch.setattr(
        protocol_checks, "run_http_protocol_checks", fake
    )
    if hasattr(cli, "run_http_protocol_checks"):
        monkeypatch.setattr(cli, "run_http_protocol_checks", fake)


def test_collect_scan_dast_findings_runs_protocol_checks_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``protocol_checks=True`` includes protocol check findings."""
    from verity import cli

    sentinel = {
        "rule_id": "MCP-TEST-PROTOCOL",
        "severity": "HIGH",
        "server_name": "remote",
        "file_path": MCP_URL,
        "message": "sentinel",
    }
    calls: list[dict[str, Any]] = []

    def fake_protocol_checks(
        url: str,
        server_name: str,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        calls.append(
            {
                "url": url,
                "server_name": server_name,
                "kwargs": kwargs,
            }
        )
        return [sentinel]

    _install_fake_dast_prober(monkeypatch, [])
    _patch_protocol_checks(monkeypatch, fake_protocol_checks)

    findings = cli._collect_scan_dast_findings(
        MCP_URL,
        "remote",
        protocol_checks=True,
    )
    assert calls, "run_http_protocol_checks was not called"
    assert sentinel in findings


def test_collect_scan_dast_findings_skips_protocol_checks_when_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``protocol_checks=False`` never invokes protocol checks."""
    from verity import cli

    calls: list[Any] = []

    def fake_protocol_checks(
        *args: Any,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        calls.append((args, kwargs))
        return []

    _install_fake_dast_prober(monkeypatch, [])
    _patch_protocol_checks(monkeypatch, fake_protocol_checks)

    cli._collect_scan_dast_findings(
        MCP_URL,
        "remote",
        protocol_checks=False,
    )
    assert calls == []


def _skip_reason_for(coverage: dict[str, Any], check: str) -> str:
    """Return a non-empty skip reason for ``check`` when reported."""
    skipped = coverage.get("skipped")
    if isinstance(skipped, dict):
        entry = skipped.get(check)
        if isinstance(entry, dict):
            return str(
                entry.get("reason") or entry.get("skip_reason") or ""
            )
        if isinstance(entry, str):
            return entry
    if isinstance(skipped, list):
        for entry in skipped:
            if isinstance(entry, dict):
                name = (
                    entry.get("check")
                    or entry.get("name")
                    or entry.get("id")
                )
                if name == check:
                    return str(
                        entry.get("reason")
                        or entry.get("skip_reason")
                        or ""
                    )
            elif entry == check:
                break
    skip_reason = coverage.get("skip_reason")
    if isinstance(skip_reason, dict):
        return str(skip_reason.get(check) or "")
    if isinstance(skip_reason, str) and check in skip_reason:
        return skip_reason
    return ""


def test_build_checks_coverage_skips_protocol_checks_when_flag_off() -> None:
    """Without ``--protocol-checks`` the check is listed as skipped."""
    from verity.cli import _build_checks_coverage

    coverage = _build_checks_coverage(
        argparse.Namespace(
            live_probe=True,
            active_probe=False,
            canary_collection=None,
            protocol_checks=False,
        )
    )
    assert "protocol_checks" not in coverage["executed"]
    assert _skip_reason_for(coverage, "protocol_checks")


def _write_config(
    tmp_path: Path,
    servers: dict[str, Any],
) -> Path:
    path = tmp_path / "mcp.json"
    path.write_text(
        json.dumps({"mcpServers": servers}),
        encoding="utf-8",
    )
    return path


def _install_offline_auditor_stubs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setenv("VERITY_CACHE_DIR", str(tmp_path / "cache"))

    from verity.discovery import auditor as auditor_module

    monkeypatch.setattr(
        auditor_module.HybridDiscoveryMatcher,
        "__init__",
        lambda self, *args, **kwargs: None,
    )
    monkeypatch.setattr(
        auditor_module.HybridDiscoveryMatcher,
        "match_static_config",
        lambda self, config: SimpleNamespace(
            matched=False,
            package_name=None,
            purl=None,
            matched_version=None,
            confidence_score=0.0,
        ),
    )
    monkeypatch.setattr(
        auditor_module.HybridDiscoveryMatcher,
        "match_live_capability",
        lambda self, capability, config: SimpleNamespace(
            matched=False,
            package_name=None,
            purl=None,
            matched_version=None,
            confidence_score=0.0,
            match_layer="NONE",
        ),
    )
    monkeypatch.setattr(
        auditor_module.VulnerabilityLookupEngine,
        "from_auto",
        classmethod(lambda cls, *args, **kwargs: None),
    )


def _install_fake_discovery_inspect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verity.discovery.transports.sse import (
        HttpSseDiscoveryTransport,
    )

    def fake_inspect(
        self: Any,
        config: Any,
    ) -> SimpleNamespace:
        return SimpleNamespace(
            server_name=getattr(config, "server_name", "remote"),
            is_responsive=True,
            error_message=None,
            protocol_version=CURRENT_PROTOCOL_VERSION,
            server_info={
                "name": "stub-http-server",
                "version": "1.0.0",
            },
            tools=[],
        )

    monkeypatch.setattr(
        HttpSseDiscoveryTransport,
        "inspect",
        fake_inspect,
    )

    try:
        from verity.discovery.transports import stdio as stdio_module
    except ImportError:
        return

    for attr in dir(stdio_module):
        cls = getattr(stdio_module, attr)
        if (
            isinstance(cls, type)
            and "Stdio" in attr
            and hasattr(cls, "inspect")
        ):
            monkeypatch.setattr(cls, "inspect", fake_inspect)


def test_scan_checks_coverage_executes_protocol_checks_for_http_target(
    tmp_path: Path,

    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """HTTP/SSE targets mark ``protocol_checks`` as executed."""
    from verity import cli

    _install_offline_auditor_stubs(monkeypatch, tmp_path)
    _install_fake_discovery_inspect(monkeypatch)
    _install_fake_dast_prober(monkeypatch, [])

    protocol_calls: list[dict[str, Any]] = []

    def fake_protocol_checks(
        url: str,
        server_name: str,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        protocol_calls.append(
            {"url": url, "server_name": server_name}
        )
        return []

    _patch_protocol_checks(monkeypatch, fake_protocol_checks)

    cfg = _write_config(
        tmp_path,
        {"remote": {"url": MCP_URL, "transport": "http"}},
    )
    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(cfg),
            "--live-probe",
            "--protocol-checks",
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    report = json.loads(out)
    coverage = report["checks_coverage"]
    assert "protocol_checks" in coverage["executed"]
    assert protocol_calls
    assert rc in (0, 1)


def test_scan_checks_coverage_skips_protocol_checks_for_stdio_only_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stdio-only targets skip ``protocol_checks`` with a reason."""
    from verity import cli

    _install_offline_auditor_stubs(monkeypatch, tmp_path)
    _install_fake_discovery_inspect(monkeypatch)
    _install_fake_dast_prober(monkeypatch, [])

    called: list[Any] = []

    def fake_protocol_checks(
        *args: Any,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        called.append((args, kwargs))
        return []

    _patch_protocol_checks(monkeypatch, fake_protocol_checks)

    cfg = _write_config(
        tmp_path,
        {
            "local": {
                "command": "python",
                "args": ["-m", "server"],
                "transport": "stdio",
            }
        },
    )
    rc = cli.main(
        [
            "scan",
            "--config-file",
            str(cfg),
            "--live-probe",
            "--protocol-checks",
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    report = json.loads(out)
    coverage = report["checks_coverage"]
    assert "protocol_checks" not in coverage["executed"]
    assert _skip_reason_for(coverage, "protocol_checks")
    assert not called
    assert rc in (0, 1)


class RealContractMcpHttpClient:
    """Stand-in matching the real ``McpHttpClient`` transport contract."""

    def __init__(
        self,
        *,
        allow_private_ips: bool = False,
        insecure: bool = False,
        client_name: str = "mcp-fingerprints",
        default_headers: dict[str, str] | None = None,
        protocol_version: str = CURRENT_PROTOCOL_VERSION,
        discovery_findings: list[dict[str, Any]] | None = None,
        unadvertised_hangs: bool = False,
        origin_status: int = 403,
        host_status: int = 403,
    ) -> None:
        self.allow_private_ips = allow_private_ips
        self.insecure = insecure
        self.client_name = client_name
        self.default_headers = dict(default_headers or {})
        self.protocol_version = protocol_version
        self.discovery_findings = list(discovery_findings or [])
        self.unadvertised_hangs = unadvertised_hangs
        self.origin_status = origin_status
        self.host_status = host_status
        self.calls: list[dict[str, Any]] = []

    def _record(self, name: str, **kwargs: Any) -> None:
        self.calls.append({"name": name, **kwargs})

    def discover(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
        probe_unadvertised: bool = False,
    ) -> DiscoveryResult:
        self._record(
            "discover",
            url=url,
            headers=headers,
            timeout=timeout,
            probe_unadvertised=probe_unadvertised,
        )
        if probe_unadvertised and self.unadvertised_hangs:
            raise TimeoutError("unadvertised endpoint timed out")
        fields = getattr(DiscoveryResult, "__dataclass_fields__", {})
        if "findings" in fields:
            return DiscoveryResult(
                protocol_version=self.protocol_version,
                server_info={"name": "stub", "version": "1.0.0"},
                findings=list(self.discovery_findings),
            )
        result = DiscoveryResult(
            protocol_version=self.protocol_version,
            server_info={"name": "stub", "version": "1.0.0"},
        )
        result.findings = list(self.discovery_findings)
        return result

    def call_rpc(
        self,
        url: str | None = None,
        method: str = "",
        params: dict[str, Any] | None = None,
        *,
        request_id: int | str | None = None,
        headers: dict[str, str] | None = None,
        session_id: str | None = None,
        strip_headers: Any = None,
        override_host: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        self._record(
            "call_rpc",
            url=url,
            method=method,
            params=params,
            strip_headers=strip_headers,
            override_host=override_host,
        )
        if (
            method in ("prompts/list", "resources/list")
            and self.unadvertised_hangs
        ):
            raise TimeoutError(f"{method} timed out")
        return {
            "jsonrpc": "2.0",
            "id": request_id or 1,
            "result": {"ok": True},
        }

    def raw_request(
        self,
        url: str,
        method: str = "POST",
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 10.0,
        strip_headers: Any = None,
        override_host: str | None = None,
    ) -> HttpExchangeDiagnostic:
        self._record(
            "raw_request",
            url=url,
            method=method,
            headers=headers,
            body=body,
            strip_headers=strip_headers,
            override_host=override_host,
        )
        if headers and any(str(k).lower() == "origin" for k in headers):
            return HttpExchangeDiagnostic(
                status_code=self.origin_status,
                body_preview="",
                error=None,
            )
        if override_host is not None:
            return HttpExchangeDiagnostic(
                status_code=self.host_status,
                body_preview="",
                error=None,
            )
        return HttpExchangeDiagnostic(
            status_code=200,
            body_preview="",
            error=None,
        )


_JAVA_STACKTRACE_FINDING: dict[str, Any] = {
    "rule_id": "MCP-HTTP-STACK-TRACE-LEAK",
    "cwe": "CWE-209",
    "severity": "MEDIUM",
    "indicators": ["java-stacktrace"],
    "evidence": ["java-stacktrace"],
    "status_code": 400,
    "url": MCP_URL,
}


def _run_real_contract_checks(
    client: RealContractMcpHttpClient,
) -> list[dict[str, Any]]:
    from verity.discovery.protocol_checks import run_http_protocol_checks

    return list(
        run_http_protocol_checks(
            url=MCP_URL,
            server_name="remote",
            client=client,
        )
    )


def test_real_contract_client_reports_all_vulnerable_rules() -> None:
    """A vulnerable server triggers all protocol checks via the contract."""
    client = RealContractMcpHttpClient(
        protocol_version=LEGACY_PROTOCOL_VERSION,
        discovery_findings=[dict(_JAVA_STACKTRACE_FINDING)],
        unadvertised_hangs=True,
        origin_status=200,
        host_status=200,
    )
    findings = _run_real_contract_checks(client)
    rules = _rule_ids(findings)
    for rule in TARGET_RULES:
        assert rule in rules, f"missing {rule}: {findings}"
    cwes = _cwe_ids(findings)
    for cwe in ("CWE-209", "CWE-400", "CWE-346", "CWE-1104"):
        assert cwe in cwes, f"missing {cwe}: {findings}"

    stack_findings = [
        f
        for f in findings
        if f.get("rule_id") == STACK_TRACE_RULE
    ]
    assert len(stack_findings) == 1, stack_findings
    assert str(stack_findings[0].get("severity")) == "MEDIUM"

    legacy = [
        f
        for f in findings
        if f.get("rule_id") == LEGACY_STATEFUL_RULE
    ]
    assert legacy, findings
    assert str(legacy[0].get("severity")) == "INFO"

    raw_calls = [
        call for call in client.calls if call["name"] == "raw_request"
    ]
    origin_calls = [
        call
        for call in raw_calls
        if call.get("headers")
        and any(
            str(key).lower() == "origin"
            for key in call["headers"]
        )
    ]
    host_calls = [
        call
        for call in raw_calls
        if call.get("override_host") == "evil.example"
    ]
    assert origin_calls, client.calls
    assert host_calls, client.calls


def test_real_contract_client_clean_server_emits_no_target_rules() -> None:
    """A strict current-protocol server produces no target findings."""
    client = RealContractMcpHttpClient(
        protocol_version=CURRENT_PROTOCOL_VERSION,
        discovery_findings=[],
        unadvertised_hangs=False,
        origin_status=403,
        host_status=403,
    )
    findings = _run_real_contract_checks(client)
    assert not (_rule_ids(findings) & TARGET_RULES), findings


def test_real_contract_client_legacy_and_java_stack_trace_only() -> None:
    """Live Studio 3T shape emits legacy and stack trace only."""
    client = RealContractMcpHttpClient(
        protocol_version="2025-03-26",
        discovery_findings=[dict(_JAVA_STACKTRACE_FINDING)],
        unadvertised_hangs=False,
        origin_status=403,
        host_status=403,
    )
    findings = _run_real_contract_checks(client)
    rules = _rule_ids(findings)
    assert LEGACY_STATEFUL_RULE in rules
    assert STACK_TRACE_RULE in rules
    assert DNS_ORIGIN_RULE not in rules
    assert DNS_HOST_RULE not in rules
    assert UNADVERTISED_HANG_RULE not in rules

    legacy = [
        f for f in findings if f.get("rule_id") == LEGACY_STATEFUL_RULE
    ]
    assert str(legacy[0].get("severity")) == "INFO"
    stack = [
        f for f in findings if f.get("rule_id") == STACK_TRACE_RULE
    ]
    assert str(stack[0].get("severity")) == "MEDIUM"


def test_real_contract_client_dns_rebinding_origin_only_via_raw_request() -> (
    None
):
    """Only the accepted Origin probe yields a DNS rebinding finding."""
    client = RealContractMcpHttpClient(
        protocol_version=CURRENT_PROTOCOL_VERSION,
        discovery_findings=[],
        unadvertised_hangs=False,
        origin_status=200,
        host_status=403,
    )
    findings = _run_real_contract_checks(client)
    rules = _rule_ids(findings)
    assert DNS_ORIGIN_RULE in rules
    assert DNS_HOST_RULE not in rules


def test_real_contract_client_unadvertised_hang_deduplicated() -> None:
    """Unadvertised timeouts yield exactly one hang finding."""
    client = RealContractMcpHttpClient(
        protocol_version=CURRENT_PROTOCOL_VERSION,
        discovery_findings=[],
        unadvertised_hangs=True,
        origin_status=403,
        host_status=403,
    )
    findings = _run_real_contract_checks(client)
    hang_findings = [
        f for f in findings if f.get("rule_id") == UNADVERTISED_HANG_RULE
    ]
    assert len(hang_findings) == 1, hang_findings
    assert hang_findings[0].get("cwe_id") == "CWE-400"


def test_real_contract_client_default_construction_keyword_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default construction uses keyword-only ``McpHttpClient`` args."""
    from verity.discovery import protocol_checks

    created: list[RealContractMcpHttpClient] = []

    class TrackingRealContractClient(RealContractMcpHttpClient):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            if args:
                raise TypeError(
                    "McpHttpClient must be constructed with keywords"
                )
            kwargs.setdefault(
                "protocol_version", LEGACY_PROTOCOL_VERSION
            )
            kwargs.setdefault("discovery_findings", [])
            kwargs.setdefault("origin_status", 403)
            kwargs.setdefault("host_status", 403)
            super().__init__(**kwargs)
            created.append(self)

    transport_module = types.ModuleType("mcp_fingerprints.transport")
    transport_module.McpHttpClient = (  # type: ignore[attr-defined]
        TrackingRealContractClient
    )
    package_module = types.ModuleType("mcp_fingerprints")
    package_module.transport = transport_module  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "mcp_fingerprints.transport", transport_module
    )
    monkeypatch.setitem(sys.modules, "mcp_fingerprints", package_module)
    if hasattr(protocol_checks, "McpHttpClient"):
        monkeypatch.setattr(
            protocol_checks,
            "McpHttpClient",
            TrackingRealContractClient,
        )

    findings = protocol_checks.run_http_protocol_checks(
        url=MCP_URL,
        server_name="remote",
    )
    assert created, "McpHttpClient was not constructed"
    assert LEGACY_STATEFUL_RULE in _rule_ids(findings), findings
