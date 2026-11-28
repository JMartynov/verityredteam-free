"""Scrubbed, thread-safe activity log buffer with SSE-compatible events."""

from __future__ import annotations

import contextlib
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TextIO

from verity.scanner.credential_patterns import (
    CREDENTIAL_VALUE_PATTERNS,
    PEM_PRIVATE_KEY_BLOCK_PATTERN,
    is_placeholder_value,
)

__all__ = ["ActivityEvent", "ActivityLogBuffer", "sanitize_activity_text"]

_ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_LEFT = re.compile(r"\x1b")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_WS = re.compile(r"\s+")
_VERB_CHARS = re.compile(r"[^A-Z0-9_-]+")


def _scrub_string(text: str) -> str:
    from verity.discovery.config_scanner import MultiClientConfigScanner

    for pattern in CREDENTIAL_VALUE_PATTERNS:
        text = pattern.sub("****", text)
    text = PEM_PRIVATE_KEY_BLOCK_PATTERN.sub("****", text)

    def _repl(match: re.Match[str]) -> str:
        pwd = match.group(1) if match.groups() else ""
        if not pwd or pwd.startswith("$") or is_placeholder_value(pwd):
            return match.group(0)
        s, _e = match.span(0)
        ps, pe = match.span(1)
        full = match.group(0)
        return full[: ps - s] + "****" + full[pe - s :]

    return MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN.sub(_repl, text)


def sanitize_activity_text(text: str) -> str:
    """Strip ANSI/OSC escapes, control chars, and secrets from arbitrary text."""
    if not text:
        return ""
    cleaned = _ANSI_CSI.sub("", text)
    cleaned = _ANSI_OSC.sub("", cleaned)
    cleaned = _ANSI_LEFT.sub("", cleaned)
    cleaned = _scrub_string(cleaned)
    cleaned = _CTRL.sub(" ", cleaned)
    return _WS.sub(" ", cleaned).strip()


@dataclass
class ActivityEvent:
    """Structural record for a single viewer activity entry."""

    id: int
    ts: str
    verb: str
    target: str = ""
    outcome: str = ""
    status: str = "ok"
    duration_ms: float = 0.0
    run_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "verb": self.verb,
            "target": self.target,
            "outcome": self.outcome,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "run_id": self.run_id,
        }


class ActivityLogBuffer:
    """Thread-safe ring buffer that also writes one-line scrubbed terminal logs."""

    def __init__(
        self,
        maxlen: int = 500,
        stream: TextIO | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._events: deque[ActivityEvent] = deque(maxlen=maxlen)
        self._stream = stream
        self._on_event = on_event
        self._next_id = 1

    def record(
        self,
        verb: str,
        target: str = "",
        outcome: str = "",
        *,
        status: str = "ok",
        duration_ms: float | int = 0,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        normalized = _VERB_CHARS.sub("-", (verb or "EVENT").upper()).strip("-") or "EVENT"
        clean_target = sanitize_activity_text(target)
        clean_outcome = sanitize_activity_text(outcome)
        clock = time.strftime("%H:%M:%S")
        ts = datetime.now(UTC).isoformat()
        with self._lock:
            event_id = self._next_id
            self._next_id += 1
            ev = ActivityEvent(
                id=event_id,
                ts=ts,
                verb=normalized,
                target=clean_target,
                outcome=clean_outcome,
                status=str(status or "ok"),
                duration_ms=float(duration_ms or 0),
                run_id=run_id,
            )
            self._events.append(ev)
            payload = ev.to_dict()
            if self._stream is not None:
                line = (
                    f"[{clock}] {normalized} {clean_target} -> "
                    f"{clean_outcome or 'ok'} ({int(ev.duration_ms)}ms)\n"
                )
                with contextlib.suppress(Exception):
                    self._stream.write(line)
                    self._stream.flush()
        cb = self._on_event
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(payload)
        return payload

    def list_events(
        self, since_id: int = 0, limit: int = 200
    ) -> list[dict[str, Any]]:
        with self._lock:
            events = [ev.to_dict() for ev in self._events if ev.id > since_id]
        if limit > 0:
            return events[-limit:]
        return events
