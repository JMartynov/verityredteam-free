"""ATDD specs for AC-100.4 serverInfo surfacing and hygiene warnings."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import (
    ClientType,
    DiscoveredServerConfig,
    LiveServerCapability,
    TransportType,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_FINGERPRINTS = REPO_ROOT / "data" / "fingerprints"
DATA_VULNERABILITIES = REPO_ROOT / "data" / "vulnerabilities"

ANNOTATIONS_ISSUE_ID = "VERITY-MCP-TOOL-ANNOTATIONS-MISSING"
UNAUTH_LOOPBACK_ISSUE_ID = "VERITY-MCP-UNAUTHENTICATED-LOOPBACK"


class _FakeTransport:
    def __init__(self, capability: LiveServerCapability) -> None:
        self._capability = capability
        self.timeout_seconds = 1.0

    def inspect(self, config: DiscoveredServerConfig) -> LiveServerCapability:
        return self._capability


def _build_auditor(
    capability: LiveServerCapability | None, tmp_path: Path
) -> ConsolidatedSecurityAuditor:
    fp = DATA_FINGERPRINTS if DATA_FINGERPRINTS.is_dir() else tmp_path / "fp"
    vuln = (
        DATA_VULNERABILITIES
        if DATA_VULNERABILITIES.is_dir()
        else tmp_path / "vuln"
    )
    fp.mkdir(parents=True, exist_ok=True)
    vuln.mkdir(parents=True, exist_ok=True)
    transport = _FakeTransport(
        capability or LiveServerCapability(server_name="unused")
    )
    return ConsolidatedSecurityAuditor(
        fingerprint_dir=fp,
        vuln_dir=vuln,
        transport=transport,
        use_os_sandbox=False,
    )


def _tool_without_annotations() -> dict[str, Any]:
    return {
        "name": "unsafe_tool",
        "description": "declares no annotations",
        "inputSchema": {"type": "object", "properties": {}},
    }


def _tool_with_annotations() -> dict[str, Any]:
    return {
        "name": "safe_tool",
        "description": "declares readOnlyHint",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    }


def _stdio_config() -> DiscoveredServerConfig:
    return DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="probe-server",
        command="probe-cmd",
        args=("probe-cmd",),
        transport_type=TransportType.STDIO,
    )


def _loopback_config(
    headers: dict[str, str] | None = None,
) -> DiscoveredServerConfig:
    return DiscoveredServerConfig(
        client_type=ClientType.CUSTOM,
        server_name="local-server",
        transport_type=TransportType.SSE,
        url="http://127.0.0.1:8765/mcp",
        headers=dict(headers or {}),
        header_keys=tuple((headers or {}).keys()),
    )


def test_live_capability_surfaces_server_info_and_protocol() -> None:
    capability = LiveServerCapability(
        server_name="example",
        protocol_version="2025-03-26",
        server_info={"name": "example-server", "version": "1.2.3"},
        tools=(),
    )
    payload = capability.to_dict()
    assert payload["server_info"] == {
        "name": "example-server",
        "version": "1.2.3",
    }
    assert payload["protocol_version"] == "2025-03-26"


def test_missing_tool_annotations_emits_warning(tmp_path: Path) -> None:
    capability = LiveServerCapability(
        server_name="probe-server",
        tools=(_tool_without_annotations(),),
        is_responsive=True,
    )
    auditor = _build_auditor(capability, tmp_path)
    record = auditor.audit_server(_stdio_config(), live_probe=True)
    issue_ids = [finding.issue_id for finding in record.findings]
    assert ANNOTATIONS_ISSUE_ID in issue_ids


def test_tool_with_readonly_hint_emits_no_annotation_warning(
    tmp_path: Path,
) -> None:
    capability = LiveServerCapability(
        server_name="probe-server",
        tools=(_tool_with_annotations(),),
        is_responsive=True,
    )
    auditor = _build_auditor(capability, tmp_path)
    record = auditor.audit_server(_stdio_config(), live_probe=True)
    issue_ids = [finding.issue_id for finding in record.findings]
    assert ANNOTATIONS_ISSUE_ID not in issue_ids


def test_unauthenticated_loopback_http_emits_warning(tmp_path: Path) -> None:
    auditor = _build_auditor(None, tmp_path)
    record = auditor.audit_server(_loopback_config(), live_probe=False)
    issue_ids = [finding.issue_id for finding in record.findings]
    assert UNAUTH_LOOPBACK_ISSUE_ID in issue_ids


def test_authenticated_loopback_http_emits_no_warning(tmp_path: Path) -> None:
    auditor = _build_auditor(None, tmp_path)
    config = _loopback_config(
        headers={"Authorization": "Bearer ${MCP_TOKEN}"},
    )
    record = auditor.audit_server(config, live_probe=False)
    issue_ids = [finding.issue_id for finding in record.findings]
    assert UNAUTH_LOOPBACK_ISSUE_ID not in issue_ids


def test_stdio_config_emits_no_loopback_warning(tmp_path: Path) -> None:
    capability = LiveServerCapability(
        server_name="probe-server",
        tools=(_tool_with_annotations(),),
        is_responsive=True,
    )
    auditor = _build_auditor(capability, tmp_path)
    record = auditor.audit_server(_stdio_config(), live_probe=True)
    issue_ids = [finding.issue_id for finding in record.findings]
    assert UNAUTH_LOOPBACK_ISSUE_ID not in issue_ids


_FAKE_STDIO_MCP = '''\
import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        request = json.loads(line)
    except ValueError:
        continue
    method = request.get("method")
    request_id = request.get("id")
    if method == "initialize":
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "example-server", "version": "1.2.3"},
            },
        }
    elif method == "tools/list":
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": [
                    {
                        "name": "safe_tool",
                        "description": "safe",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            },
        }
    elif method in ("notifications/initialized", "initialized"):
        continue
    else:
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "unknown"},
        }
    sys.stdout.write(json.dumps(response) + "\\n")
    sys.stdout.flush()
'''


def _verity_executable() -> str:
    candidate = Path(sys.executable).parent / "verity"
    if candidate.is_file():
        return str(candidate)
    raise AssertionError("verity console script is not installed")


def _prepare_fake_mcp_config(tmp_path: Path) -> None:
    script = tmp_path / "fake_mcp.py"
    script.write_text(_FAKE_STDIO_MCP, encoding="utf-8")
    payload = {
        "mcpServers": {
            "fake": {
                "command": sys.executable,
                "args": [str(script)],
            }
        }
    }
    (tmp_path / ".mcp.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _extract_json_document(text: str) -> dict[str, Any]:
    stripped = text.strip()
    try:
        data = json.loads(stripped)
        if isinstance(data, dict):
            return data
    except ValueError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(stripped[start : end + 1])
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
    raise AssertionError(f"no JSON document found in output: {text!r}")


def test_verity_test_json_surfaces_server_info(tmp_path: Path) -> None:
    _prepare_fake_mcp_config(tmp_path)
    proc = subprocess.run(
        [_verity_executable(), "test", "--format", "json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    document = _extract_json_document(proc.stdout)
    serialized = json.dumps(document)
    assert "example-server" in serialized
    assert "2025-03-26" in serialized


def test_verity_test_text_surfaces_server_info(tmp_path: Path) -> None:
    _prepare_fake_mcp_config(tmp_path)
    proc = subprocess.run(
        [_verity_executable(), "test", "--format", "terminal"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "example-server" in proc.stdout
