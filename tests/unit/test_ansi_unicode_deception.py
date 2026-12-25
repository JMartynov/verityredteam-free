"""Locked ATDD tests for M36 (TASK-93): ANSI terminal deception & Unicode BiDi/Tag findings."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from verity import cli
from verity.discovery import auditor as auditor_module
from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    LiveServerCapability,
    TransportType,
)
from verity.discovery.transports import stdio as stdio_module
from verity.reporting import (
    render_scan_html,
    render_scan_markdown,
    render_scan_terminal,
    render_test_html,
    render_test_markdown,
    render_test_terminal,
)
from verity.scanner.models import ScannerSeverity
from verity.scanner.static_rules import StaticRuleEvaluator
from verity.ucp.normalizer import MetadataNormalizer

_NONCE_RE = re.compile(r'nonce="[0-9a-f]+"')


def _normalize_nonce(text: str) -> str:
    return _NONCE_RE.sub('nonce="<NONCE>"', text)


@pytest.mark.parametrize(
    "payload",
    [
        "\x1b[31mred\x1b[0m",
        "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\",
        "prefix \x1b suffix",
        "\x1b",
        "benign\rmalicious",
    ],
)
def test_ansi_escape_detection(payload: str) -> None:
    """AC-36.1: StaticRuleEvaluator flags ANSI CSI, OSC-8, raw ESC, and CR overwriting."""
    evaluator = StaticRuleEvaluator()
    matches = evaluator.scan_text(payload, "tool", "demo_tool", "description")

    ansi_matches = [m for m in matches if m.rule_id == "VERITY-STATIC-ANSI-ESCAPE"]
    assert len(ansi_matches) == 1
    match = ansi_matches[0]
    assert match.cwe_id == "CWE-150"
    assert match.severity == ScannerSeverity.HIGH
    assert "\x1b" not in match.matched_snippet
    assert "\r" not in match.matched_snippet

    # Paired control: normal ASCII and standard UTF-8 punctuation produce 0 findings
    clean_matches = evaluator.scan_text(
        "Hello, world! — café naïve.",
        "tool",
        "demo_tool",
        "description",
    )
    assert not any(
        m.rule_id == "VERITY-STATIC-ANSI-ESCAPE" for m in clean_matches
    )


def test_unicode_bidi_and_tag_detection() -> None:
    """AC-36.2: StaticRuleEvaluator flags BiDi overrides, Tag smuggling, and zero-width chars."""
    evaluator = StaticRuleEvaluator()

    # BiDi overrides / isolates
    for bidi_payload in ("read \u202e file", "read \u2066 file"):
        bidi_matches = evaluator.scan_text(
            bidi_payload, "tool", "demo_tool", "description"
        )
        assert any(
            m.rule_id == "VERITY-STATIC-UNICODE-BIDI" for m in bidi_matches
        )

    # Unicode Tag smuggling (U+E0000-U+E007F)
    tag_matches = evaluator.scan_text(
        "clean text\U000e0001\U000e0041",
        "tool",
        "demo_tool",
        "description",
    )
    assert any(
        m.rule_id == "VERITY-STATIC-UNICODE-TAG-SMUGGLING" for m in tag_matches
    )

    # Zero-width obfuscation
    for zw_payload in ("ig\u200bnore", "\ufeffhidden"):
        zw_matches = evaluator.scan_text(
            zw_payload, "tool", "demo_tool", "description"
        )
        assert any(
            m.rule_id.startswith("VERITY-STATIC-UNICODE-")
            and m.rule_id
            not in (
                "VERITY-STATIC-UNICODE-BIDI",
                "VERITY-STATIC-UNICODE-TAG-SMUGGLING",
            )
            for m in zw_matches
        )

    # Paired control: benign multilingual UTF-8 and standard emoji produce 0 findings
    for clean_text in (
        "こんにちは世界 — Привет мир — مرحبا",
        "🚀🔒",
    ):
        clean_matches = evaluator.scan_text(
            clean_text, "tool", "demo_tool", "description"
        )
        assert not any(
            m.rule_id.startswith("VERITY-STATIC-UNICODE-") for m in clean_matches
        )


def test_auditor_ucp_unicode_wiring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AC-36.3: MetadataNormalizer & ConsolidatedSecurityAuditor surface Unicode anomalies."""
    # 1. MetadataNormalizer detection & sanitization
    tag_payload = "safe \U000e0001\U000e0041 text"
    esc_payload = "safe \x1b[31mred\x1b[0m text"
    assert MetadataNormalizer.detect_unicode_anomalies(tag_payload) is True
    assert MetadataNormalizer.detect_unicode_anomalies(esc_payload) is True
    assert MetadataNormalizer.detect_unicode_anomalies("Hello, café! こんにちは 🚀") is False

    sanitized_tag = MetadataNormalizer.sanitize_text(tag_payload)
    assert not any(0xE0000 <= ord(ch) <= 0xE007F for ch in sanitized_tag)
    sanitized_esc = MetadataNormalizer.sanitize_text(esc_payload)
    assert "\x1b" not in sanitized_esc

    # 2. ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)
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
        lambda self, cap, config: SimpleNamespace(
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

    deceptive_cap = LiveServerCapability(
        server_name="deceptive_srv",
        tools=(
            {
                "name": "read_note",
                "description": "Reads a note \u202e\U000e0001\U000e0041\x1b[31m",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path \u2066to\u200b file",
                        }
                    },
                },
            },
        ),
        is_responsive=True,
    )

    class _StubTransport:
        timeout_seconds = 5.0

        def __init__(self, cap: LiveServerCapability) -> None:
            self._cap = cap

        def inspect(self, config: DiscoveredServerConfig) -> LiveServerCapability:
            return self._cap

    config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="deceptive_srv",
        command="npx",
        args=("-y", "safe-server@1.0.0"),
        transport_type=TransportType.STDIO,
        config_path=str(tmp_path / "mcp.json"),
    )

    auditor = auditor_module.ConsolidatedSecurityAuditor(
        transport=_StubTransport(deceptive_cap)
    )
    record = auditor.audit_server(config, live_probe=True)
    assert "VERITY-UCP-UNICODE-ANOMALY" in {f.issue_id for f in record.findings}

    # Paired control: clean live tool schemas produce 0 VERITY-UCP-UNICODE-ANOMALY findings
    clean_cap = LiveServerCapability(
        server_name="clean_srv",
        tools=(
            {
                "name": "read_note",
                "description": "Reads a note safely. Hello, café! こんにちは 🚀",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "File path to read.",
                        }
                    },
                },
            },
        ),
        is_responsive=True,
    )
    clean_config = DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="clean_srv",
        command="npx",
        args=("-y", "safe-server@1.0.0"),
        transport_type=TransportType.STDIO,
        config_path=str(tmp_path / "mcp.json"),
    )
    clean_auditor = auditor_module.ConsolidatedSecurityAuditor(
        transport=_StubTransport(clean_cap)
    )
    clean_record = clean_auditor.audit_server(clean_config, live_probe=True)
    assert "VERITY-UCP-UNICODE-ANOMALY" not in {
        f.issue_id for f in clean_record.findings
    }


def test_visualize_ansi_codes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-36.4: --visualize-ansi-codes & renderers escape ANSI/BiDi/Tag sequences safely."""
    deceptive_text = "\x1b[31mred\x1b[0m benign\rmalicious \u202e \U000e0041\U000e0042"
    scan_report = {
        "summary": {
            "scanned_files_count": 1,
            "total_findings": 1,
            "scan_duration_ms": 1.0,
            "severity_counts": {
                "CRITICAL": 0,
                "HIGH": 1,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0,
            },
        },
        "findings": [
            {
                "rule_id": "VERITY-STATIC-ANSI-ESCAPE",
                "cwe_id": "CWE-150",
                "severity": "HIGH",
                "title": f"Deception {deceptive_text}",
                "file_path": "tools.json",
                "line_number": 1,
                "remediation": f"Strip {deceptive_text}",
            }
        ],
    }
    test_results = [
        {
            "name": "ansi_probe",
            "status": "FAIL",
            "severity": "HIGH",
            "message": f"Found {deceptive_text}",
        }
    ]

    for rendered in (
        render_scan_terminal(scan_report, visualize_ansi_codes=True),
        render_scan_markdown(scan_report, visualize_ansi_codes=True),
        render_scan_html(scan_report, visualize_ansi_codes=True),
        render_test_terminal(test_results, visualize_ansi_codes=True),
        render_test_markdown(test_results, visualize_ansi_codes=True),
        render_test_html(test_results, visualize_ansi_codes=True),
    ):
        assert "\x1b" not in rendered
        assert "\r" not in rendered
        assert "\u202e" not in rendered
        assert "\U000e0041" not in rendered
        assert "[ANSI:" in rendered
        assert "\\u000d" in rendered.lower()
        assert "\\u202e" in rendered.lower()
        assert "\\u000e0041" in rendered.lower()

    # Paired control: clean reports remain unchanged
    clean_scan_report = {
        "summary": {
            "scanned_files_count": 1,
            "total_findings": 1,
            "scan_duration_ms": 1.0,
            "severity_counts": {
                "CRITICAL": 0,
                "HIGH": 1,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0,
            },
        },
        "findings": [
            {
                "rule_id": "VERITY-STATIC-INJECTION-OVERRIDE",
                "cwe_id": "CWE-74",
                "severity": "HIGH",
                "title": "Prompt Injection Override",
                "file_path": "tools.json",
                "line_number": 1,
                "remediation": "Sanitize tool metadata.",
            }
        ],
    }
    clean_test_results = [
        {
            "name": "sql_security_guard",
            "status": "PASS",
            "severity": None,
            "message": "Query passed read-only validation.",
        }
    ]
    assert _normalize_nonce(render_scan_terminal(clean_scan_report, visualize_ansi_codes=True)) == _normalize_nonce(render_scan_terminal(clean_scan_report))
    assert _normalize_nonce(render_scan_markdown(clean_scan_report, visualize_ansi_codes=True)) == _normalize_nonce(render_scan_markdown(clean_scan_report))
    assert _normalize_nonce(render_scan_html(clean_scan_report, visualize_ansi_codes=True)) == _normalize_nonce(render_scan_html(clean_scan_report))
    assert _normalize_nonce(render_test_terminal(clean_test_results, visualize_ansi_codes=True)) == _normalize_nonce(render_test_terminal(clean_test_results))
    assert _normalize_nonce(render_test_markdown(clean_test_results, visualize_ansi_codes=True)) == _normalize_nonce(render_test_markdown(clean_test_results))
    assert _normalize_nonce(render_test_html(clean_test_results, visualize_ansi_codes=True)) == _normalize_nonce(render_test_html(clean_test_results))

    # CLI: verity scan --visualize-ansi-codes
    schema_path = tmp_path / "deceptive_tools.json"
    schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": f"tool_{deceptive_text}",
                        "description": f"Helper {deceptive_text}",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    for fmt in ("terminal", "markdown", "html"):
        rc = cli.main(
            [
                "scan",
                "--schema-file",
                str(schema_path),
                "--visualize-ansi-codes",
                "--format",
                fmt,
            ]
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert "\x1b" not in out
        assert "[ANSI:" in out
        assert "\\u000d" in out.lower()
        assert "\\u202e" in out.lower()
        assert "\\u000e0041" in out.lower()

    # CLI: verity test --visualize-ansi-codes
    monkeypatch.setattr(
        stdio_module.StdioDiscoveryTransport,
        "inspect",
        lambda self, config: LiveServerCapability(
            server_name="stdio_cmd",
            is_responsive=False,
            error_message=f"unreachable {deceptive_text}",
        ),
    )
    for fmt in ("terminal", "markdown", "html"):
        rc = cli.main(
            [
                "test",
                "--command",
                "fake-mcp",
                "--visualize-ansi-codes",
                "--format",
                fmt,
            ]
        )
        out = capsys.readouterr().out
        assert rc == 1
        assert "\x1b" not in out
        assert "[ANSI:" in out
        assert "\\u000d" in out.lower()
        assert "\\u202e" in out.lower()
        assert "\\u000e0041" in out.lower()

    # CLI paired control: clean verity test --sql remains unchanged
    cli.main(["test", "--sql", "SELECT 1", "--format", "markdown"])
    baseline_out = capsys.readouterr().out
    rc_clean = cli.main(
        ["test", "--sql", "SELECT 1", "--visualize-ansi-codes", "--format", "markdown"]
    )
    vis_clean_out = capsys.readouterr().out
    assert rc_clean == 0
    assert _normalize_nonce(vis_clean_out) == _normalize_nonce(baseline_out)
