"""Acceptance tests for the in-server FSM workflow gatekeeper (TASK-43)."""

from __future__ import annotations

from typing import Any

from verity.mcp_server.fsm.store import SessionStore
from verity.mcp_server.fsm.tools import (
    verity_workflow_get_state,
    verity_workflow_reset,
    verity_workflow_start,
    verity_workflow_submit_step,
)

_STEP1_STDIO: dict[str, Any] = {
    "mcp_type": "stdio",
    "manifest_path": "/workspace/mcp.json",
    "command": "python",
    "args": ["-m", "server"],
}
_STEP2_STDIO: dict[str, Any] = {
    "tools_count": 5,
    "resources_count": 0,
    "prompts_count": 1,
    "requires_network": False,
    "requires_filesystem": True,
}
_STEP2_SSE: dict[str, Any] = {
    "tools_count": 9,
    "resources_count": 2,
    "prompts_count": 3,
    "requires_network": True,
    "requires_filesystem": False,
}
_STEP3_LOCAL: dict[str, Any] = {
    "cwe_findings": ["CWE-22: Path Traversal in read_file tool"],
    "permission_boundary_score": 4,
    "untrusted_sinks": ["os.path.join with unsanitized user input"],
}
_STEP3_NETWORK: dict[str, Any] = {
    "cwe_findings": ["CWE-918: Server-Side Request Forgery in fetch_url tool"],
    "permission_boundary_score": 6,
    "untrusted_sinks": ["requests.get with user-controlled URL"],
}
_STEP4: dict[str, Any] = {
    "remediation_steps": [
        "Pin dependency versions",
        "Enforce path allowlist",
        "Restrict network egress",
    ],
    "patch_diff": "--- a/server.py\n+++ b/server.py\n@@ -1 +1 @@\n-old\n+new\n",
}


def _start(store: SessionStore) -> str:
    response = verity_workflow_start("mcp_audit", store=store)
    assert response["current_step"] == "DETECT_TYPE"
    assert isinstance(response["required_schema"], dict)
    session_id = response["session_id"]
    assert isinstance(session_id, str)
    assert session_id.startswith("sess_")
    return session_id


def _submit(
    store: SessionStore,
    session_id: str,
    step_name: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    response = verity_workflow_submit_step(
        session_id,
        step_name,
        dict(payload),
        store=store,
    )
    assert response["status"] == "SUCCESS"
    assert response["completed_step"] == step_name
    return response


def test_full_happy_path_stdio_branch() -> None:
    store = SessionStore()
    session_id = _start(store)

    step1 = _submit(store, session_id, "DETECT_TYPE", _STEP1_STDIO)
    assert step1["next_step"] == "CLASSIFY_STDIO"
    assert step1["accumulated_context"]["DETECT_TYPE"]["mcp_type"] == "stdio"

    step2 = _submit(store, session_id, "CLASSIFY_STDIO", _STEP2_STDIO)
    assert step2["next_step"] == "AUDIT_LOCAL_PERMISSIONS"

    step3 = _submit(store, session_id, "AUDIT_LOCAL_PERMISSIONS", _STEP3_LOCAL)
    assert step3["next_step"] == "REMEDIATION_PLAN"

    step4 = _submit(store, session_id, "REMEDIATION_PLAN", _STEP4)
    assert step4["next_step"] == "FINAL_REPORT"
    assert step4["is_completed"] is True

    state = verity_workflow_get_state(session_id, store=store)
    assert state["session_id"] == session_id
    assert state["current_step"] == "FINAL_REPORT"
    assert state["is_completed"] is True
    assert len(state["history"]) == 4


def test_full_happy_path_sse_branch() -> None:
    store = SessionStore()
    session_id = _start(store)

    step1 = _submit(
        store,
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "sse", "manifest_path": "/workspace/mcp-sse.json"},
    )
    assert step1["next_step"] == "CLASSIFY_SSE"
    assert step1["accumulated_context"]["DETECT_TYPE"]["mcp_type"] == "sse"

    step2 = _submit(store, session_id, "CLASSIFY_SSE", _STEP2_SSE)
    assert step2["next_step"] == "AUDIT_NETWORK_SECURITY"

    step3 = _submit(store, session_id, "AUDIT_NETWORK_SECURITY", _STEP3_NETWORK)
    assert step3["next_step"] == "REMEDIATION_PLAN"

    step4 = _submit(store, session_id, "REMEDIATION_PLAN", _STEP4)
    assert step4["next_step"] == "FINAL_REPORT"
    assert step4["is_completed"] is True

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "FINAL_REPORT"
    assert state["is_completed"] is True
    assert len(state["history"]) == 4


def test_full_happy_path_stream_branch() -> None:
    store = SessionStore()
    session_id = _start(store)

    step1 = _submit(
        store,
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "stream", "manifest_path": "/workspace/mcp-stream.json"},
    )
    assert step1["next_step"] == "CLASSIFY_SSE"
    accumulated = step1["accumulated_context"]["DETECT_TYPE"]
    assert accumulated["mcp_type"] == "stream"

    step2 = _submit(store, session_id, "CLASSIFY_SSE", _STEP2_SSE)
    assert step2["next_step"] == "AUDIT_NETWORK_SECURITY"

    step3 = _submit(store, session_id, "AUDIT_NETWORK_SECURITY", _STEP3_NETWORK)
    assert step3["next_step"] == "REMEDIATION_PLAN"

    step4 = _submit(store, session_id, "REMEDIATION_PLAN", _STEP4)
    assert step4["next_step"] == "FINAL_REPORT"
    assert step4["is_completed"] is True

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "FINAL_REPORT"
    assert state["is_completed"] is True
    assert len(state["history"]) == 4


def test_unhappy_path_step_skipping_blocked() -> None:
    store = SessionStore()
    session_id = _start(store)

    response = verity_workflow_submit_step(
        session_id,
        "AUDIT_LOCAL_PERMISSIONS",
        dict(_STEP3_LOCAL),
        store=store,
    )
    assert response["status"] == "ERROR"
    assert response["is_error"] is True
    assert "TRANSITION_DENIED" in response["error_code"]
    assert "Current active step is 'DETECT_TYPE'" in response["message"]

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "DETECT_TYPE"
    assert state["history"] == []


def test_unhappy_path_schema_validation_failure() -> None:
    store = SessionStore()
    session_id = _start(store)

    missing = verity_workflow_submit_step(
        session_id,
        "DETECT_TYPE",
        {"manifest_path": "/workspace/mcp.json"},
        store=store,
    )
    assert missing["status"] == "ERROR"
    assert missing["is_error"] is True
    assert "VALIDATION_ERROR" in missing["error_code"]
    assert "mcp_type" in missing["message"]
    assert "Field required" in missing["message"]

    invalid = verity_workflow_submit_step(
        session_id,
        "DETECT_TYPE",
        {
            "mcp_type": "quantum_transport",
            "manifest_path": "/workspace/mcp.json",
        },
        store=store,
    )
    assert invalid["status"] == "ERROR"
    assert invalid["is_error"] is True
    assert "VALIDATION_ERROR" in invalid["error_code"]
    assert "Input should be 'stdio', 'sse' or 'stream'" in invalid["message"]

    state = verity_workflow_get_state(session_id, store=store)
    assert state["current_step"] == "DETECT_TYPE"
    assert state["history"] == []


def test_multi_session_isolation() -> None:
    store = SessionStore()
    sess1 = _start(store)
    sess2 = _start(store)
    assert sess1 != sess2

    step1 = _submit(store, sess1, "DETECT_TYPE", _STEP1_STDIO)
    step2 = _submit(
        store,
        sess2,
        "DETECT_TYPE",
        {"mcp_type": "sse", "manifest_path": "/workspace/mcp-sse.json"},
    )
    assert step1["next_step"] == "CLASSIFY_STDIO"
    assert step2["next_step"] == "CLASSIFY_SSE"

    state1 = verity_workflow_get_state(sess1, store=store)
    state2 = verity_workflow_get_state(sess2, store=store)
    assert state1["current_step"] == "CLASSIFY_STDIO"
    assert state2["current_step"] == "CLASSIFY_SSE"
    assert state1["accumulated_context"]["DETECT_TYPE"]["mcp_type"] == "stdio"
    assert state2["accumulated_context"]["DETECT_TYPE"]["mcp_type"] == "sse"
    assert set(state1["accumulated_context"]) == {"DETECT_TYPE"}
    assert set(state2["accumulated_context"]) == {"DETECT_TYPE"}

    _submit(store, sess1, "CLASSIFY_STDIO", _STEP2_STDIO)
    state2_after = verity_workflow_get_state(sess2, store=store)
    assert state2_after["current_step"] == "CLASSIFY_SSE"
    assert set(state2_after["accumulated_context"]) == {"DETECT_TYPE"}


def test_session_reset_and_replay() -> None:
    store = SessionStore()
    session_id = _start(store)
    _submit(
        store,
        session_id,
        "DETECT_TYPE",
        {"mcp_type": "stdio", "manifest_path": "/workspace/mcp.json"},
    )

    reset = verity_workflow_reset(session_id, store=store)
    assert reset["status"] == "RESET_OK"
    assert session_id in reset["message"]

    missing = verity_workflow_get_state(session_id, store=store)
    assert missing["status"] == "ERROR"
    assert missing["is_error"] is True
    assert "SESSION_NOT_FOUND" in missing["error_code"]
