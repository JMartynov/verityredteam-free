"""Deterministic FSM engine for the in-server workflow gatekeeper."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from typing import Any

from verity.mcp_server.fsm.schemas import (
    STEP_SCHEMA_MAP,
    get_step_schema,
    validate_step_payload,
)
from verity.mcp_server.fsm.store import SessionStore

_TERMINAL_STEP = "FINAL_REPORT"
_INITIAL_STEP = "DETECT_TYPE"
_STATIC_TRANSITIONS: dict[str, str] = {
    "CLASSIFY_STDIO": "AUDIT_LOCAL_PERMISSIONS",
    "CLASSIFY_SSE": "AUDIT_NETWORK_SECURITY",
    "AUDIT_LOCAL_PERMISSIONS": "REMEDIATION_PLAN",
    "AUDIT_NETWORK_SECURITY": "REMEDIATION_PLAN",
    "REMEDIATION_PLAN": _TERMINAL_STEP,
}


class FsmEngine:
    """Drives the sequential security-audit workflow state machine."""

    def __init__(self, store: SessionStore | None = None) -> None:
        self.store = store if store is not None else SessionStore()

    @staticmethod
    def _error(code: str, message: str) -> dict[str, Any]:
        return {
            "status": "ERROR",
            "is_error": True,
            "error_code": code,
            "message": message,
        }

    @staticmethod
    def _next_step(step_name: str, normalized: dict[str, Any]) -> str | None:
        if step_name == "DETECT_TYPE":
            mcp_type = normalized.get("mcp_type")
            if mcp_type == "stdio":
                return "CLASSIFY_STDIO"
            if mcp_type in ("sse", "stream"):
                return "CLASSIFY_SSE"
            return None
        return _STATIC_TRANSITIONS.get(step_name)

    def start_workflow(self, workflow_type: str = "mcp_audit") -> dict[str, Any]:
        """Start a new workflow session and return its initial descriptor."""
        session = self.store.create_session(
            workflow_type=workflow_type, initial_step=_INITIAL_STEP
        )
        return {
            "session_id": session.session_id,
            "workflow_type": session.workflow_type,
            "current_step": session.current_step,
            "is_completed": session.is_completed,
            "required_schema": get_step_schema(_INITIAL_STEP),
        }

    def submit_step(
        self, session_id: str, step_name: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Advance ``session_id`` by submitting ``step_name`` with ``payload``."""
        with self.store.transaction():
            session = self.store.get_session(session_id)
            if session is None:
                return self._error(
                    "SESSION_NOT_FOUND", f"Session '{session_id}' not found."
                )

            if session.is_completed:
                return self._error(
                    "TRANSITION_DENIED",
                    f"Workflow already completed at '{session.current_step}'.",
                )

            if step_name != session.current_step:
                return self._error(
                    "TRANSITION_DENIED",
                    f"Cannot submit '{step_name}'. "
                    f"Current active step is '{session.current_step}'.",
                )

            ok, normalized, error = validate_step_payload(step_name, payload)
            if not ok or normalized is None:
                return self._error("VALIDATION_ERROR", error or "Invalid payload.")

            next_step = self._next_step(step_name, normalized)
            if next_step is None:
                return self._error(
                    "TRANSITION_DENIED",
                    f"No valid transition from step '{step_name}'.",
                )

            is_completed = next_step == _TERMINAL_STEP
            now = datetime.now(UTC).isoformat()

            session.accumulated_context[step_name] = normalized
            session.history.append(
                {
                    "step": step_name,
                    "payload": copy.deepcopy(normalized),
                    "timestamp": now,
                }
            )
            session.current_step = next_step
            session.is_completed = is_completed
            session.updated_at = now
            self.store.save_session(session)

            required_schema = (
                None
                if is_completed or next_step not in STEP_SCHEMA_MAP
                else get_step_schema(next_step)
            )
            return {
                "status": "SUCCESS",
                "session_id": session.session_id,
                "completed_step": step_name,
                "next_step": next_step,
                "current_step": next_step,
                "is_completed": is_completed,
                "required_schema": required_schema,
                "accumulated_context": copy.deepcopy(session.accumulated_context),
                "history": copy.deepcopy(session.history),
            }

    def get_state(self, session_id: str) -> dict[str, Any]:
        """Return a snapshot of ``session_id`` or a SESSION_NOT_FOUND error."""
        with self.store.transaction():
            session = self.store.get_session(session_id)
            if session is None:
                return self._error(
                    "SESSION_NOT_FOUND", f"Session '{session_id}' not found."
                )
            required_schema = (
                None
                if session.is_completed or session.current_step not in STEP_SCHEMA_MAP
                else get_step_schema(session.current_step)
            )
            return {
                "session_id": session.session_id,
                "workflow_type": session.workflow_type,
                "current_step": session.current_step,
                "is_completed": session.is_completed,
                "required_schema": required_schema,
                "accumulated_context": copy.deepcopy(session.accumulated_context),
                "history": copy.deepcopy(session.history),
            }

    def reset_session(self, session_id: str) -> dict[str, Any]:
        """Delete ``session_id`` and confirm the reset."""
        if not self.store.delete_session(session_id):
            return self._error(
                "SESSION_NOT_FOUND", f"Session '{session_id}' not found."
            )
        return {
            "status": "RESET_OK",
            "session_id": session_id,
            "message": f"Session '{session_id}' has been reset.",
        }
