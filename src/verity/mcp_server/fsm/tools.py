"""MCP tool wrappers for the in-server FSM workflow gatekeeper."""

from __future__ import annotations

from typing import Any

from verity.mcp_server.fsm.engine import FsmEngine
from verity.mcp_server.fsm.store import SessionStore

WORKFLOW_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "verity_workflow_start",
        "description": (
            "Start a new Verity FSM workflow session and return its initial step."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workflow_type": {
                    "type": "string",
                    "default": "mcp_audit",
                    "description": "Workflow identifier (default: 'mcp_audit').",
                },
            },
        },
    },
    {
        "name": "verity_workflow_submit_step",
        "description": (
            "Submit the payload for the current active step of a workflow session."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "step_name": {"type": "string"},
                "payload": {"type": "object"},
            },
            "required": ["session_id", "step_name", "payload"],
        },
    },
    {
        "name": "verity_workflow_get_state",
        "description": (
            "Return the current state, accumulated context, and history of a "
            "workflow session."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "verity_workflow_reset",
        "description": "Delete a workflow session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        },
    },
]

WORKFLOW_TOOL_NAMES: frozenset[str] = frozenset(
    tool["name"] for tool in WORKFLOW_TOOL_DEFINITIONS
)

_DEFAULT_STORE = SessionStore()


def verity_workflow_start(
    workflow_type: str = "mcp_audit", store: SessionStore | None = None
) -> dict[str, Any]:
    """Start a new workflow session."""
    engine = FsmEngine(store=store if store is not None else _DEFAULT_STORE)
    return engine.start_workflow(workflow_type=workflow_type)


def verity_workflow_submit_step(
    session_id: str,
    step_name: str,
    payload: dict[str, Any],
    store: SessionStore | None = None,
) -> dict[str, Any]:
    """Submit a workflow step payload."""
    engine = FsmEngine(store=store if store is not None else _DEFAULT_STORE)
    return engine.submit_step(session_id, step_name, payload)


def verity_workflow_get_state(
    session_id: str, store: SessionStore | None = None
) -> dict[str, Any]:
    """Return the current workflow session state."""
    engine = FsmEngine(store=store if store is not None else _DEFAULT_STORE)
    return engine.get_state(session_id)


def verity_workflow_reset(
    session_id: str, store: SessionStore | None = None
) -> dict[str, Any]:
    """Delete a workflow session."""
    engine = FsmEngine(store=store if store is not None else _DEFAULT_STORE)
    return engine.reset_session(session_id)


def execute_workflow_tool(
    tool_name: str,
    arguments: dict[str, Any],
    store: SessionStore | None = None,
) -> dict[str, Any]:
    """Dispatch a workflow tool by name (used by the MCP server)."""
    if not isinstance(arguments, dict):
        return {
            "status": "ERROR",
            "is_error": True,
            "error_code": "INVALID_ARGUMENTS",
            "message": "arguments: Input should be a valid dictionary",
        }
    if tool_name == "verity_workflow_start":
        return verity_workflow_start(
            workflow_type=arguments.get("workflow_type", "mcp_audit"),
            store=store,
        )
    if tool_name == "verity_workflow_submit_step":
        return verity_workflow_submit_step(
            session_id=arguments.get("session_id", ""),
            step_name=arguments.get("step_name", ""),
            payload=arguments.get("payload", {}) or {},
            store=store,
        )
    if tool_name == "verity_workflow_get_state":
        return verity_workflow_get_state(
            session_id=arguments.get("session_id", ""), store=store
        )
    if tool_name == "verity_workflow_reset":
        return verity_workflow_reset(
            session_id=arguments.get("session_id", ""), store=store
        )
    return {
        "status": "ERROR",
        "is_error": True,
        "error_code": "UNKNOWN_WORKFLOW_TOOL",
        "message": f"Unknown workflow tool: {tool_name}",
    }
