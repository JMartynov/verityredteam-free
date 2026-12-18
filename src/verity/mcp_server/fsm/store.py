"""Thread-safe workflow session store (in-memory or SQLite WAL)."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any


@dataclass
class WorkflowSession:
    """In-memory representation of a single workflow session."""

    session_id: str
    workflow_type: str
    current_step: str
    history: list[dict[str, Any]] = field(default_factory=list)
    accumulated_context: dict[str, Any] = field(default_factory=dict)
    is_completed: bool = False
    created_at: str = ""
    updated_at: str = ""


class SessionStore:
    """Thread-safe workflow session store.

    With ``db_path=None`` the store is purely in-memory (zero filesystem
    side effects). Providing a ``db_path`` enables SQLite persistence with
    WAL journaling; a fresh store loaded against the same path restores any
    previously persisted sessions.
    """

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, WorkflowSession] = {}
        self._db_path: Path | None = None
        self._conn: sqlite3.Connection | None = None

        if db_path is not None:
            self._db_path = Path(db_path)
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self._db_path), check_same_thread=False
            )
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_sessions (
                    session_id TEXT PRIMARY KEY,
                    workflow_type TEXT NOT NULL,
                    current_step TEXT NOT NULL,
                    history TEXT NOT NULL,
                    accumulated_context TEXT NOT NULL,
                    is_completed INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            self._load_all()

    @classmethod
    def default_db_path(cls) -> Path:
        """Return the canonical on-disk session database path."""
        return Path.home() / ".verity" / "workflow_sessions.db"

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Serialize a read-modify-write sequence against this store."""
        with self._lock:
            yield

    def close(self) -> None:
        """Close the underlying SQLite connection, if any."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> SessionStore:
        """Enter the runtime context for this store."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Exit the runtime context and close the SQLite connection."""
        self.close()

    def _load_all(self) -> None:
        if self._conn is None:
            return
        rows = self._conn.execute(
            "SELECT session_id, workflow_type, current_step, history, "
            "accumulated_context, is_completed, created_at, updated_at "
            "FROM workflow_sessions"
        ).fetchall()
        for (
            session_id,
            workflow_type,
            current_step,
            history_raw,
            context_raw,
            completed,
            created_at,
            updated_at,
        ) in rows:
            self._sessions[session_id] = WorkflowSession(
                session_id=session_id,
                workflow_type=workflow_type,
                current_step=current_step,
                history=json.loads(history_raw),
                accumulated_context=json.loads(context_raw),
                is_completed=bool(completed),
                created_at=created_at,
                updated_at=updated_at,
            )

    def _persist(self, session: WorkflowSession) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT OR REPLACE INTO workflow_sessions
            (session_id, workflow_type, current_step, history,
             accumulated_context, is_completed, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session.session_id,
                session.workflow_type,
                session.current_step,
                json.dumps(session.history),
                json.dumps(session.accumulated_context),
                1 if session.is_completed else 0,
                session.created_at,
                session.updated_at,
            ),
        )
        self._conn.commit()

    def create_session(
        self, workflow_type: str = "mcp_audit", initial_step: str = "DETECT_TYPE"
    ) -> WorkflowSession:
        """Create and persist a new workflow session."""
        with self._lock:
            now = datetime.now(UTC).isoformat()
            session = WorkflowSession(
                session_id=f"sess_{uuid.uuid4()}",
                workflow_type=workflow_type,
                current_step=initial_step,
                history=[],
                accumulated_context={},
                is_completed=False,
                created_at=now,
                updated_at=now,
            )
            self._sessions[session.session_id] = session
            self._persist(session)
            return session

    def get_session(self, session_id: str) -> WorkflowSession | None:
        """Return the session for ``session_id`` if present."""
        with self._lock:
            return self._sessions.get(session_id)

    def save_session(self, session: WorkflowSession) -> None:
        """Persist ``session`` (in-memory + optional SQLite)."""
        with self._lock:
            self._sessions[session.session_id] = session
            self._persist(session)

    def delete_session(self, session_id: str) -> bool:
        """Delete ``session_id`` and return whether a session was removed."""
        with self._lock:
            existed = self._sessions.pop(session_id, None) is not None
            if existed and self._conn is not None:
                self._conn.execute(
                    "DELETE FROM workflow_sessions WHERE session_id = ?",
                    (session_id,),
                )
                self._conn.commit()
            return existed
