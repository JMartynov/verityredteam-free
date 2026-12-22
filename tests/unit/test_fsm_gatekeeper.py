"""Unit tests for the in-server FSM workflow gatekeeper (TASK-43)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from verity.fingerprint.matcher import FingerprintMatcher
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.fsm.engine import FsmEngine
from verity.mcp_server.fsm.schemas import (
    Step1DetectTypePayload,
    Step2ClassifyCapabilitiesPayload,
    Step3SecurityAuditPayload,
    Step4RemediationPayload,
    get_step_schema,
    validate_step_payload,
)
from verity.mcp_server.fsm.store import SessionStore
from verity.mcp_server.fsm.tools import (
    verity_workflow_get_state,
    verity_workflow_reset,
    verity_workflow_start,
    verity_workflow_submit_step,
)
from verity.mcp_server.schemas import TOOL_DEFINITIONS, UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.server import VerityDiscoveryMcpServer

_STEP2_VALID: dict[str, Any] = {
    "tools_count": 5,
    "resources_count": 0,
    "prompts_count": 1,
    "requires_network": False,
    "requires_filesystem": True,
}
_STEP3_VALID: dict[str, Any] = {
    "cwe_findings": ["CWE-22: Path Traversal in read_file tool"],
    "permission_boundary_score": 4,
    "untrusted_sinks": ["os.path.join with unsanitized user input"],
}
_STEP4_VALID: dict[str, Any] = {
    "remediation_steps": [
        "Pin dependency versions",
        "Enforce path allowlist",
        "Restrict network egress",
    ],
    "patch_diff": "--- a/server.py\n+++ b/server.py\n@@ -1 +1 @@\n-old\n+new\n",
}


# ---------------------------------------------------------------------------
# Schema validation and JSON Schema generation
# ---------------------------------------------------------------------------
def test_step_payload_dataclasses_construct() -> None:
    p1 = Step1DetectTypePayload(
        mcp_type="stdio",
        manifest_path="/workspace/mcp.json",
        command="python",
        args=["-m", "server"],
    )
    assert p1.mcp_type == "stdio"
    assert p1.manifest_path == "/workspace/mcp.json"
    assert p1.args == ["-m", "server"]

    p2 = Step2ClassifyCapabilitiesPayload(**_STEP2_VALID)
    assert p2.tools_count == 5
    assert p2.requires_filesystem is True

    p3 = Step3SecurityAuditPayload(**_STEP3_VALID)
    assert p3.permission_boundary_score == 4
    assert p3.cwe_findings == ["CWE-22: Path Traversal in read_file tool"]

    p4 = Step4RemediationPayload(**_STEP4_VALID)
    assert p4.remediation_steps
    assert p4.patch_diff is not None


@pytest.mark.parametrize(
    "payload_cls",
    [
        Step1DetectTypePayload,
        Step2ClassifyCapabilitiesPayload,
        Step3SecurityAuditPayload,
        Step4RemediationPayload,
    ],
)
def test_payload_classes_expose_json_schema(payload_cls: type) -> None:
    helper = getattr(payload_cls, "json_schema", None)
    if helper is None:
        helper = getattr(payload_cls, "model_json_schema", None)
    assert callable(helper)
    schema = helper()
    assert schema["type"] == "object"
    assert isinstance(schema["properties"], dict)


def test_valid_step_payloads() -> None:
    ok, normalized, error = validate_step_payload(
        "DETECT_TYPE",
        {
            "mcp_type": "stdio",
            "manifest_path": "/workspace/mcp.json",
            "command": "python",
            "args": ["-m", "server"],
        },
    )
    assert ok is True
    assert error is None
    assert normalized is not None
    assert normalized["mcp_type"] == "stdio"

    ok, normalized, error = validate_step_payload("CLASSIFY_STDIO", dict(_STEP2_VALID))
    assert ok is True
    assert error is None
    assert normalized is not None
    assert normalized["tools_count"] == 5

    ok, normalized, error = validate_step_payload(
        "AUDIT_LOCAL_PERMISSIONS", dict(_STEP3_VALID)
    )
    assert ok is True
    assert error is None
    assert normalized is not None
    assert normalized["permission_boundary_score"] == 4

    ok, normalized, error = validate_step_payload(
        "REMEDIATION_PLAN", dict(_STEP4_VALID)
    )
    assert ok is True
    assert error is None
    assert normalized is not None
    assert normalized["remediation_steps"]

    # patch_diff is optional
    ok, normalized, error = validate_step_payload(
        "REMEDIATION_PLAN", {"remediation_steps": ["Pin dependencies"]}
    )
    assert ok is True
    assert error is None
    assert normalized is not None
    assert normalized.get("patch_diff") is None


@pytest.mark.parametrize(
    ("step_name", "payload", "missing_field"),
    [
        ("DETECT_TYPE", {"manifest_path": "/workspace/mcp.json"}, "mcp_type"),
        (
            "CLASSIFY_STDIO",
            {k: v for k, v in _STEP2_VALID.items() if k != "tools_count"},
            "tools_count",
        ),
        (
            "AUDIT_LOCAL_PERMISSIONS",
            {"cwe_findings": [], "permission_boundary_score": 5},
            "untrusted_sinks",
        ),
        ("REMEDIATION_PLAN", {"patch_diff": "diff"}, "remediation_steps"),
    ],
)
def test_missing_required_field_rejected(
    step_name: str, payload: dict[str, Any], missing_field: str
) -> None:
    ok, normalized, error = validate_step_payload(step_name, payload)
    assert ok is False
    assert normalized is None
    assert error is not None
    assert missing_field in error
    assert "Field required" in error


def test_invalid_mcp_type_enum_rejected() -> None:
    ok, normalized, error = validate_step_payload(
        "DETECT_TYPE",
        {"mcp_type": "quantum_transport", "manifest_path": "/workspace/mcp.json"},
    )
    assert ok is False
    assert normalized is None
    assert error is not None
    assert "Input should be 'stdio', 'sse' or 'stream'" in error


@pytest.mark.parametrize(
    ("step_name", "payload"),
    [
        ("CLASSIFY_STDIO", {**_STEP2_VALID, "tools_count": -1}),
        ("CLASSIFY_STDIO", {**_STEP2_VALID, "tools_count": True}),
        ("CLASSIFY_STDIO", {**_STEP2_VALID, "resources_count": -1}),
        ("CLASSIFY_STDIO", {**_STEP2_VALID, "prompts_count": True}),
        ("CLASSIFY_STDIO", {**_STEP2_VALID, "requires_network": "yes"}),
        ("AUDIT_LOCAL_PERMISSIONS", {**_STEP3_VALID, "permission_boundary_score": 0}),
        ("AUDIT_LOCAL_PERMISSIONS", {**_STEP3_VALID, "permission_boundary_score": 11}),
        ("AUDIT_LOCAL_PERMISSIONS", {**_STEP3_VALID, "cwe_findings": "CWE-22"}),
        ("AUDIT_LOCAL_PERMISSIONS", {**_STEP3_VALID, "untrusted_sinks": "os.path.join"}),
        ("REMEDIATION_PLAN", {**_STEP4_VALID, "remediation_steps": "fix"}),
    ],
)
def test_invalid_payloads_rejected(step_name: str, payload: dict[str, Any]) -> None:
    ok, normalized, error = validate_step_payload(step_name, payload)
    assert ok is False
    assert normalized is None
    assert error


def test_get_step_schema_detect_type() -> None:
    schema = get_step_schema("DETECT_TYPE")
    assert schema["type"] == "object"
    assert isinstance(schema["properties"], dict)
    required = schema.get("required", [])
    assert "mcp_type" in required
    assert "manifest_path" in required


@pytest.mark.parametrize(
    "step_name",
    [
        "DETECT_TYPE",
        "CLASSIFY_STDIO",
        "CLASSIFY_SSE",
        "AUDIT_LOCAL_PERMISSIONS",
        "AUDIT_NETWORK_SECURITY",
        "REMEDIATION_PLAN",
    ],
)
def test_get_step_schema_all_steps(step_name: str) -> None:
    schema = get_step_schema(step_name)
    assert schema["type"] == "object"
    assert isinstance(schema["properties"], dict)


# ---------------------------------------------------------------------------
# SessionStore
# ---------------------------------------------------------------------------
def test_default_db_path() -> None:
    expected = Path.home() / ".verity" / "workflow_sessions.db"
    assert SessionStore.default_db_path() == expected


def test_in_memory_store_lifecycle() -> None:
    store = SessionStore()
    started = verity_workflow_start(store=store)
    session_id = started["session_id"]
    assert session_id.startswith("sess_")

    initial = verity_workflow_get_state(session_id, store=store)
    assert initial["current_step"] == "DETECT_TYPE"
    assert initial["is_completed"] is False

    submitted = verity_workflow_submit_step(
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
        store=store,
    )
    assert submitted["status"] == "SUCCESS"

    updated = verity_workflow_get_state(session_id, store=store)
    assert updated["current_step"] == "CLASSIFY_STDIO"
    assert updated["accumulated_context"]["DETECT_TYPE"]["mcp_type"] == "stdio"

    reset = verity_workflow_reset(session_id, store=store)
    assert reset["status"] == "RESET_OK"

    missing = verity_workflow_get_state(session_id, store=store)
    assert missing["status"] == "ERROR"
    assert missing["is_error"] is True
    assert "SESSION_NOT_FOUND" in missing["error_code"]


def test_sqlite_wal_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "workflow_sessions.db"
    first = SessionStore(db_path=db_path)
    started = verity_workflow_start(store=first)
    session_id = started["session_id"]

    submitted = verity_workflow_submit_step(
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
        store=first,
    )
    assert submitted["status"] == "SUCCESS"
    before = verity_workflow_get_state(session_id, store=first)

    second = SessionStore(db_path=db_path)
    after = verity_workflow_get_state(session_id, store=second)
    assert db_path.exists()
    assert after["session_id"] == session_id
    assert after["current_step"] == before["current_step"]
    assert after["history"] == before["history"]
    assert after["accumulated_context"] == before["accumulated_context"]
    assert after["is_completed"] == before["is_completed"]


def test_thread_safety_distinct_sessions() -> None:
    store = SessionStore()
    results: list[str] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        try:
            started = verity_workflow_start(store=store)
            session_id = started["session_id"]
            manifest = f"/workspace/mcp-{index}.json"
            response = verity_workflow_submit_step(
                session_id,
                "DETECT_TYPE",
                {"mcp_type": "stdio", "manifest_path": manifest},
                store=store,
            )
            assert response["status"] == "SUCCESS"
            state = verity_workflow_get_state(session_id, store=store)
            assert state["current_step"] == "CLASSIFY_STDIO"
            accumulated = state["accumulated_context"]["DETECT_TYPE"]
            assert accumulated["manifest_path"] == manifest
            with lock:
                results.append(session_id)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(index,)) for index in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    assert len(results) == 8
    assert len(set(results)) == 8
    assert all(session_id.startswith("sess_") for session_id in results)


# ---------------------------------------------------------------------------
# FsmEngine
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("mcp_type", "expected_next"),
    [
        ("stdio", "CLASSIFY_STDIO"),
        ("sse", "CLASSIFY_SSE"),
        ("stream", "CLASSIFY_SSE"),
    ],
)
def test_engine_routes_branches(mcp_type: str, expected_next: str) -> None:
    store = SessionStore()
    engine = FsmEngine(store=store)
    assert engine is not None

    started = verity_workflow_start(store=store)
    response = verity_workflow_submit_step(
        started["session_id"],
        "DETECT_TYPE",
        {"mcp_type": mcp_type, "manifest_path": "/workspace/mcp.json"},
        store=store,
    )
    assert response["status"] == "SUCCESS"
    assert response["next_step"] == expected_next
    accumulated = response["accumulated_context"]["DETECT_TYPE"]
    assert accumulated["mcp_type"] == mcp_type


def test_out_of_order_denied_leaves_state_unchanged() -> None:
    store = SessionStore()
    session_id = verity_workflow_start(store=store)["session_id"]

    response = verity_workflow_submit_step(
        session_id,
        "AUDIT_LOCAL_PERMISSIONS",
        dict(_STEP3_VALID),
        store=store,
    )
    assert response["status"] == "ERROR"
    assert response["is_error"] is True
    assert "TRANSITION_DENIED" in response["error_code"]
    assert "Current active step is 'DETECT_TYPE'" in response["message"]

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "DETECT_TYPE"
    assert state["history"] == []


def _run_stdio_flow(store: SessionStore) -> str:
    session_id = verity_workflow_start(store=store)["session_id"]
    assert (
        verity_workflow_submit_step(
            session_id,
            "DETECT_TYPE",
            {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
            store=store,
        )["next_step"]
        == "CLASSIFY_STDIO"
    )
    assert (
        verity_workflow_submit_step(
            session_id,
            "CLASSIFY_STDIO",
            dict(_STEP2_VALID),
            store=store,
        )["next_step"]
        == "AUDIT_LOCAL_PERMISSIONS"
    )
    assert (
        verity_workflow_submit_step(
            session_id,
            "AUDIT_LOCAL_PERMISSIONS",
            dict(_STEP3_VALID),
            store=store,
        )["next_step"]
        == "REMEDIATION_PLAN"
    )
    final = verity_workflow_submit_step(
        session_id,
        "REMEDIATION_PLAN",
        dict(_STEP4_VALID),
        store=store,
    )
    assert final["status"] == "SUCCESS"
    assert final["next_step"] == "FINAL_REPORT"
    assert final["is_completed"] is True
    return session_id


def test_post_completion_submission_rejected() -> None:
    store = SessionStore()
    session_id = _run_stdio_flow(store)

    response = verity_workflow_submit_step(
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
        store=store,
    )
    assert response["status"] == "ERROR"
    assert response["is_error"] is True
    assert "TRANSITION_DENIED" in response["error_code"]

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "FINAL_REPORT"
    assert state["is_completed"] is True
    assert len(state["history"]) == 4


def test_unknown_session_rejected() -> None:
    store = SessionStore()
    missing_id = "sess_00000000-0000-0000-0000-000000000000"

    response = verity_workflow_submit_step(
        missing_id,
        "DETECT_TYPE",
        {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
        store=store,
    )
    assert response["status"] == "ERROR"
    assert response["is_error"] is True
    assert "SESSION_NOT_FOUND" in response["error_code"]

    state = verity_workflow_get_state(missing_id, store=store)
    assert state["status"] == "ERROR"
    assert state["is_error"] is True
    assert "SESSION_NOT_FOUND" in state["error_code"]


# ---------------------------------------------------------------------------
# MCP server opt-in gating
# ---------------------------------------------------------------------------
def _make_context() -> ServerContext:
    return ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())


def _parse_tool_result(resp: dict[str, Any]) -> dict[str, Any]:
    content = resp["result"]["content"]
    return json.loads(content[0]["text"])


def _tool_call(
    server: VerityDiscoveryMcpServer,
    request_id: int,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert resp is not None
    return _parse_tool_result(resp)


def test_server_default_hides_workflow_tools() -> None:
    server = VerityDiscoveryMcpServer(_make_context())
    resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 10, "method": "tools/list"}
    )
    assert resp is not None
    names = {tool["name"] for tool in resp["result"]["tools"]}
    assert not any(name.startswith("verity_workflow_") for name in names)
    assert len(UNIFIED_TOOL_DEFINITIONS) == 5
    assert len(TOOL_DEFINITIONS) == 10


def test_server_opt_in_workflow_tools_end_to_end() -> None:
    server = VerityDiscoveryMcpServer(_make_context(), enable_workflow_fsm=True)
    list_resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 11, "method": "tools/list"}
    )
    assert list_resp is not None
    names = {tool["name"] for tool in list_resp["result"]["tools"]}
    expected = {
        "verity_workflow_start",
        "verity_workflow_submit_step",
        "verity_workflow_get_state",
        "verity_workflow_reset",
    }
    assert expected <= names

    started = _tool_call(
        server,
        12,
        "verity_workflow_start",
        {"workflow_type": "mcp_audit"},
    )
    session_id = started["session_id"]
    assert session_id.startswith("sess_")
    assert started["current_step"] == "DETECT_TYPE"

    submitted = _tool_call(
        server,
        13,
        "verity_workflow_submit_step",
        {
            "session_id": session_id,
            "step_name": "DETECT_TYPE",
            "payload": {
                "mcp_type": "stdio",
                "manifest_path": "/workspace/mcp.json",
            },
        },
    )
    assert submitted["status"] == "SUCCESS"
    assert submitted["next_step"] == "CLASSIFY_STDIO"

    state = _tool_call(
        server,
        14,
        "verity_workflow_get_state",
        {"session_id": session_id},
    )
    assert state["current_step"] == "CLASSIFY_STDIO"

    reset = _tool_call(
        server,
        15,
        "verity_workflow_reset",
        {"session_id": session_id},
    )
    assert reset["status"] == "RESET_OK"


# ---------------------------------------------------------------------------
# CLI flag
# ---------------------------------------------------------------------------
def _cli_parser() -> Any:
    import verity.cli as cli

    for attr in ("build_parser", "_build_parser", "create_parser"):
        builder = getattr(cli, attr, None)
        if callable(builder):
            return builder()
    parser = getattr(cli, "parser", None)
    if parser is not None and hasattr(parser, "parse_args"):
        return parser
    raise AssertionError("verity.cli does not expose an argparse parser builder")


def test_cli_enable_workflow_fsm_flag() -> None:
    parser = _cli_parser()
    default_args = parser.parse_args(["serve"])
    assert getattr(default_args, "enable_workflow_fsm", None) is False
    enabled_args = parser.parse_args(["serve", "--enable-workflow-fsm"])
    assert getattr(enabled_args, "enable_workflow_fsm", None) is True
