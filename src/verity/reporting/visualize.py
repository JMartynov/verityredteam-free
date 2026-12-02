"""Escape invisible control characters in report text for safe terminal display."""

from __future__ import annotations

from typing import Any

_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def _has_control_chars(text: str) -> bool:
    if "\x1b" in text or "\r" in text:
        return True
    for char in text:
        if char in _BIDI_CONTROLS:
            return True
        codepoint = ord(char)
        if 0xE0000 <= codepoint <= 0xE007F:
            return True
    return False


def visualize_text(text: str) -> str:
    """Replace raw control characters with printable tokens."""
    if not text or not _has_control_chars(text):
        return text
    out: list[str] = []
    for char in text:
        if char == "\x1b":
            out.append("[ESC]")
        elif char == "\r":
            out.append("[CR]")
        elif char in _BIDI_CONTROLS:
            out.append(f"[U+{ord(char):04X}]")
        elif 0xE0000 <= ord(char) <= 0xE007F:
            out.append(f"[TAG:U+{ord(char):04X}]")
        else:
            out.append(char)
    return "".join(out)


def _visualize_value(value: Any) -> Any:
    if isinstance(value, str):
        return visualize_text(value)
    if isinstance(value, dict):
        return {key: _visualize_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_visualize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_visualize_value(item) for item in value)
    return value


def visualize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of *report* with control characters escaped."""
    return _visualize_value(report)


def visualize_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a copy of *results* with control characters escaped."""
    return _visualize_value(results)
