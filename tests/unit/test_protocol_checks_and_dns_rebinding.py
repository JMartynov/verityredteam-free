"""ATDD tests for TASK-129 protocol checks and DNS rebinding probe wiring.

These Red-phase tests describe the expected behaviour of the
``--protocol-checks`` CLI flag and the integration of ``HttpDastProber``
into ``verity scan --live-probe`` and ``verity test --url``.
"""

from __future__ import annotations

import json
import sys
import types
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from verity import cli
from verity.discovery import auditor as auditor_module
from verity.discovery.transports.sse import HttpSseDiscoveryTransport

DNS_REBINDING_ORIGIN = "MCP-HTTP-DNS-REBINDING-ORIGIN"
DNS_REBINDING_HOST = "MCP-HTTP-DNS-REBINDING-HOST"
LEGACY_STATEFUL = "MCP-PROTO-LEGACY-STATEFUL"
UNADVERTISED_HANG = "MCP-HTTP-UNADVERTISED-HANG"

PROTOCOL_DETECTION_RULES = (
    DNS_REBINDING_ORIGIN,
    DNS_REBINDING_HOST,
    LEGACY_STATEFUL,
    UNADVERTISED_HANG,
)

LEGACY_PROTOCOL_VERSION = "2025-03-26"
CURRENT_PROTOCOL_VERSION = "2026-07-28"
MCP_URL = "http://127.0.0.1:8765/mcp"


def _run_cli(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> tuple[int, str, str]:
    """Run ``verity`` in-process and return ``(exit_code, stdout, stderr)``."""
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _write_config(tmp_path: Path, servers: dict[str, Any]) -> Path:
    """Write a minimal ``mcp.json`` with ``servers`` under ``mcpServers``."""
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def _dast_finding(rule_id: str, severity: str) -> dict[str, Any]:
    """Build a deterministic finding payload returned by the fake prober."""
    return {
        "rule_id": rule_id,
        "title": rule_id,
        "severity": severity,
        "message": f"{rule_id} detected by fake HttpDastProber.",
        "cwe_id": "CWE-350",
    }


def _vulnerable_findings(
    _url: str, protocol_checks: bool
) -> list[dict[str, Any]]:
    """Return vulnerable findings, gating the hang check on protocol checks."""
    findings = [
        _dast_finding(DNS_REBINDING_ORIGIN, "CRITICAL"),
        _dast_finding(DNS_REBINDING_HOST, "CRITICAL"),
        _dast_finding(LEGACY_STATEFUL, "HIGH"),
    ]
    if protocol_checks:
        findings.append(_dast_finding(UNADVERTISED_HANG, "MEDIUM"))
    return findings


def _origin_only_findings(
    _url: str, _protocol_checks: bool
) -> list[dict[str, Any]]:
    """Return a single DNS rebinding finding independent of protocol checks."""
    return [_dast_finding(DNS_REBINDING_ORIGIN, "CRITICAL")]


def _benign_findings(
    _url: str, _protocol_checks: bool
) -> list[dict[str, Any]]:
    """Return no findings for the paired benign protocol configuration."""
    return []


class DastProbeSpy:
    """Spawn fake ``HttpDastProber`` classes that record every invocation."""

    def __init__(
        self,
        findings_factory: Callable[[str, bool], list[dict[str, Any]]],
    ) -> None:
        """Store the factory used to compute findings per probe call."""
        self._findings_factory = findings_factory
        self.init_kwargs: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []

    def make_class(self) -> type:
        """Return a fake ``HttpDastProber`` class bound to this spy."""
        spy = self

        class FakeHttpDastProber:
            """Stand-in for ``mcp_vulnerabilities.probe.HttpDastProber``."""

            def __init__(self, *args: Any, **kwargs: Any) -> None:
                """Record constructor arguments without touching the network."""
                self._init_kwargs = dict(kwargs)
                spy.init_kwargs.append(dict(kwargs))

            def _handle(
                self, url: str, call_kwargs: dict[str, Any]
            ) -> list[dict[str, Any]]:
                """Record a probe invocation and return scenario findings."""
                spy.calls.append({"url": url, "kwargs": dict(call_kwargs)})
                if "protocol_checks" in call_kwargs:
                    protocol_checks = bool(call_kwargs["protocol_checks"])
                else:
                    protocol_checks = bool(
                        self._init_kwargs.get("protocol_checks", False)
                    )
                return spy._findings_factory(url, protocol_checks)

            def probe(
                self,
                url: str | None = None,
                *,
                target_url: str | None = None,
                endpoint: str | None = None,
                target: str | None = None,
                **kwargs: Any,
            ) -> list[dict[str, Any]]:
                """Accept the keyword aliases used by ``_invoke_dast_prober``."""
                resolved = url or target_url or endpoint or target or ""
                return self._handle(resolved, kwargs)

            run = probe
            scan = probe
            execute = probe
            analyze = probe

        return FakeHttpDastProber

    @property
    def called(self) -> bool:
        """Return True when the fake prober executed at least once."""
        return bool(self.calls)

    @property
    def protocol_checks_forwarded(self) -> bool:
        """Return True if ``protocol_checks=True`` reached any component."""
        if any(
            bool(kwargs.get("protocol_checks"))
            for kwargs in self.init_kwargs
        ):
            return True
        return any(
            bool(call["kwargs"].get("protocol_checks"))
            for call in self.calls
        )


def _install_fake_dast_prober(
    monkeypatch: pytest.MonkeyPatch, spy: DastProbeSpy
) -> None:
    """Replace ``mcp_vulnerabilities.probe.HttpDastProber`` with a fake."""
    fake_cls = spy.make_class()

    for name, module in list(sys.modules.items()):
        if name.startswith("verity") and hasattr(module, "HttpDastProber"):
            monkeypatch.setattr(module, "HttpDastProber", fake_cls)

    probe_module = types.ModuleType("mcp_vulnerabilities.probe")
    probe_module.HttpDastProber = fake_cls  # type: ignore[attr-defined]
    package_module = types.ModuleType("mcp_vulnerabilities")
    package_module.probe = probe_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mcp_vulnerabilities.probe", probe_module)
    monkeypatch.setitem(sys.modules, "mcp_vulnerabilities", package_module)


def _install_fake_inspect(
    monkeypatch: pytest.MonkeyPatch,
    *,
    protocol_version: str = CURRENT_PROTOCOL_VERSION,
) -> None:
    """Replace ``HttpSseDiscoveryTransport.inspect`` with an offline stub."""

    def fake_inspect(self: Any, config: Any) -> SimpleNamespace:
        return SimpleNamespace(
            server_name=getattr(config, "server_name", "remote"),
            is_responsive=True,
            error_message=None,
            protocol_version=protocol_version,
            server_info={"name": "stub-http-server", "version": "1.0.0"},
            tools=[],
        )

    monkeypatch.setattr(HttpSseDiscoveryTransport, "inspect", fake_inspect)


def _install_offline_auditor_stubs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Patch ``ConsolidatedSecurityAuditor`` collaborators for offline runs."""
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setenv("VERITY_CACHE_DIR", str(tmp_path / "cache"))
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


def test_scan_parser_protocol_checks_default_false() -> None:
    """``verity scan`` defaults ``protocol_checks`` to False."""
    args = cli.build_parser().parse_args(["scan"])
    assert args.protocol_checks is False


def test_scan_parser_protocol_checks_flag() -> None:
    """``verity scan --protocol-checks`` sets ``protocol_checks=True``."""
    args = cli.build_parser().parse_args(["scan", "--protocol-checks"])
    assert args.protocol_checks is True


def test_test_parser_protocol_checks_default_false() -> None:
    """``verity test --url`` defaults ``protocol_checks`` to False."""
    args = cli.build_parser().parse_args(
        ["test", "--url", "http://127.0.0.1:8080/mcp"]
    )
    assert args.protocol_checks is False


def test_test_parser_protocol_checks_flag() -> None:
    """``verity test --protocol-checks`` sets ``protocol_checks=True``."""
    args = cli.build_parser().parse_args(
        ["test", "--url", "http://127.0.0.1:8080/mcp", "--protocol-checks"]
    )
    assert args.protocol_checks is True


def test_scan_live_probe_runs_dast_prober_on_http_target(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``scan --live-probe`` invokes the DAST prober on HTTP/SSE servers."""
    _install_offline_auditor_stubs(monkeypatch, tmp_path)
    spy = DastProbeSpy(_vulnerable_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=LEGACY_PROTOCOL_VERSION
    )

    cfg = _write_config(
        tmp_path,
        {"remote": {"url": MCP_URL, "transport": "http"}},
    )
    rc, out, _err = _run_cli(
        capsys,
        [
            "scan",
            "--config-file",
            str(cfg),
            "--live-probe",
            "--format",
            "json",
        ],
    )
    report = json.loads(out)
    rule_ids = {
        str(finding.get("rule_id", ""))
        for finding in report.get("findings", [])
    }
    assert rc == 0
    assert spy.called
    assert DNS_REBINDING_ORIGIN in rule_ids
    assert DNS_REBINDING_HOST in rule_ids
    assert LEGACY_STATEFUL in rule_ids
    assert UNADVERTISED_HANG not in rule_ids
    assert not spy.protocol_checks_forwarded


def test_scan_live_probe_forwards_protocol_checks(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``scan --protocol-checks`` forwards the flag and surfaces hang."""
    _install_offline_auditor_stubs(monkeypatch, tmp_path)
    spy = DastProbeSpy(_vulnerable_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=LEGACY_PROTOCOL_VERSION
    )

    cfg = _write_config(
        tmp_path,
        {"remote": {"url": MCP_URL, "transport": "http"}},
    )
    rc, out, _err = _run_cli(
        capsys,
        [
            "scan",
            "--config-file",
            str(cfg),
            "--live-probe",
            "--protocol-checks",
            "--format",
            "json",
        ],
    )
    report = json.loads(out)
    rule_ids = {
        str(finding.get("rule_id", ""))
        for finding in report.get("findings", [])
    }
    assert rc == 0
    assert spy.called
    assert spy.protocol_checks_forwarded
    assert UNADVERTISED_HANG in rule_ids


def test_test_url_forwards_protocol_checks_to_dast_prober(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``verity test --protocol-checks`` forwards the flag to the prober."""
    spy = DastProbeSpy(_vulnerable_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=LEGACY_PROTOCOL_VERSION
    )

    rc, out, _err = _run_cli(
        capsys,
        [
            "test",
            "--url",
            MCP_URL,
            "--protocol-checks",
            "--format",
            "json",
        ],
    )
    payload = json.loads(out)
    result_names = " ".join(
        str(result.get("name", "")) for result in payload.get("results", [])
    )
    assert rc == 1
    assert spy.called
    assert spy.protocol_checks_forwarded
    for rule_id in PROTOCOL_DETECTION_RULES:
        assert rule_id in result_names


def test_test_url_omits_protocol_checks_by_default(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Omitting ``--protocol-checks`` never forwards ``True`` to the prober."""
    spy = DastProbeSpy(_origin_only_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=LEGACY_PROTOCOL_VERSION
    )

    rc, out, _err = _run_cli(
        capsys,
        ["test", "--url", MCP_URL, "--format", "json"],
    )
    payload = json.loads(out)
    result_names = " ".join(
        str(result.get("name", "")) for result in payload.get("results", [])
    )
    assert rc == 1
    assert spy.called
    assert not spy.protocol_checks_forwarded
    assert DNS_REBINDING_ORIGIN in result_names
    assert UNADVERTISED_HANG not in result_names


def test_scan_protocol_checks_benign_control(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A strict, current-protocol server yields no protocol detections."""
    _install_offline_auditor_stubs(monkeypatch, tmp_path)
    spy = DastProbeSpy(_benign_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=CURRENT_PROTOCOL_VERSION
    )

    cfg = _write_config(
        tmp_path,
        {"benign": {"url": MCP_URL, "transport": "http"}},
    )
    rc, out, _err = _run_cli(
        capsys,
        [
            "scan",
            "--config-file",
            str(cfg),
            "--live-probe",
            "--protocol-checks",
            "--format",
            "json",
        ],
    )
    assert rc == 0
    assert spy.called
    assert spy.protocol_checks_forwarded
    for rule_id in PROTOCOL_DETECTION_RULES:
        assert rule_id not in out


def test_test_url_protocol_checks_benign_control(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A strict, current-protocol server yields no protocol detections."""
    spy = DastProbeSpy(_benign_findings)
    _install_fake_dast_prober(monkeypatch, spy)
    _install_fake_inspect(
        monkeypatch, protocol_version=CURRENT_PROTOCOL_VERSION
    )

    rc, out, _err = _run_cli(
        capsys,
        [
            "test",
            "--url",
            MCP_URL,
            "--protocol-checks",
            "--format",
            "json",
        ],
    )
    assert rc == 0
    assert spy.called
    assert spy.protocol_checks_forwarded
    for rule_id in PROTOCOL_DETECTION_RULES:
        assert rule_id not in out
