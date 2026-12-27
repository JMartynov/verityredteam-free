#!/usr/bin/env python3
"""Dedicated mention linter for PR/comment bodies and JSON metadata payloads.

Pure stdlib so it can run from any CI job or local hook. Raw ``@username``
mentions are rejected in PR bodies, issue/review comments and JSON metadata
files while backticked handles (`` `@user` ``), email addresses and npm scoped
packages (``@scope/pkg``) are allowed. Maintainers may bypass the block for a
PR by applying the ``approved-upstream-ping`` label.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterator
from glob import glob
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from check_git_trailers import find_unquoted_mentions  # noqa: E402

BYPASS_LABEL = "approved-upstream-ping"
AUDIT_MESSAGE = f"AUDIT: mention check bypassed via label '{BYPASS_LABEL}'"

_FENCED_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-\[\]]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_NPM_VERSION_RE = (
    r"(?:"
    r"v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?"  # semver / numeric version
    r"|latest|next|beta|alpha|rc|canary|nightly|stable"  # dist-tags
    r"|[\^~<>=]*v?\d+(?:\.\d+){0,2}(?:\.x)?"  # semver ranges
    r"|\*"  # wildcard
    r")"
)
_NPM_SCOPE_RE = re.compile(
    r"@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:@" + _NPM_VERSION_RE + r")?"
)


def _strip_code(text: str) -> str:
    """Remove fenced code blocks and inline code spans from ``text``."""
    text = _FENCED_RE.sub(" ", text)
    return _INLINE_CODE_RE.sub(" ", text)


def find_disallowed_mentions(text: str) -> list[str]:
    """Return raw ``@username`` mentions, ignoring code, emails and npm scopes."""
    if not isinstance(text, str) or not text:
        return []
    cleaned = _strip_code(text)
    cleaned = _EMAIL_RE.sub(" ", cleaned)
    cleaned = _NPM_SCOPE_RE.sub(" ", cleaned)
    return find_unquoted_mentions(cleaned)


def scan_text(text: str, *, source: str = "text") -> list[str]:
    """Return error strings for disallowed mentions found in ``text``."""
    return [
        f"unquoted @mention {mention} in {source}"
        for mention in find_disallowed_mentions(text)
    ]


def _walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, Any]]:
    """Yield ``(json_path, string_value)`` for every string inside ``value``."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")


def scan_json_file(path: Path) -> list[str]:
    """Scan every string value in a JSON file for disallowed mentions."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"failed to read {path}: {exc}"]
    errors: list[str] = []
    for json_path, text in _walk_strings(data):
        for mention in find_disallowed_mentions(text):
            errors.append(f"unquoted @mention {mention} at {json_path} in {path}")
    return errors


def _label_name(label: Any) -> str:
    """Return a label's name whether given as a string or a mapping."""
    if isinstance(label, dict):
        return str(label.get("name", "")).strip()
    return str(label).strip()


def _split_labels(raw: str) -> list[str]:
    """Split a comma-separated or JSON-array label payload into names."""
    text = raw.strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [name for name in (_label_name(item) for item in parsed) if name]
    return [part.strip() for part in text.split(",") if part.strip()]


def has_bypass_label(labels: str | list[str] | None) -> bool:
    """Return True when ``labels`` contains the maintainer bypass label."""
    if labels is None:
        return False
    if isinstance(labels, list):
        names = [name for name in (_label_name(item) for item in labels) if name]
    else:
        names = _split_labels(labels)
    return BYPASS_LABEL in names


def _resolve_labels(args: argparse.Namespace) -> list[str]:
    """Collect PR labels from ``--labels`` values and ``--labels-env`` vars."""
    labels: list[str] = []
    for value in args.labels:
        labels.extend(_split_labels(value))
    for env_name in args.labels_env:
        raw = os.environ.get(env_name, "")
        if raw:
            labels.extend(_split_labels(raw))
    return labels


def _collect_errors(
    args: argparse.Namespace, *, skip_text: bool = False
) -> list[str]:
    """Scan all requested text sources and JSON metadata files."""
    errors: list[str] = []
    if not skip_text:
        for env_name in args.text_env:
            text = os.environ.get(env_name, "")
            if text:
                errors.extend(scan_text(text, source=f"env:{env_name}"))
        for file_name in args.text_file:
            path = Path(file_name)
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                errors.append(f"failed to read {path}: {exc}")
                continue
            if text:
                errors.extend(scan_text(text, source=str(path)))
    for pattern in args.json_paths:
        for matched in sorted(glob(pattern, recursive=True)):
            path = Path(matched)
            if path.is_file():
                errors.extend(scan_json_file(path))
    return errors


def main(argv: list[str] | None = None) -> int:
    """Entry point for the mention linter CLI."""
    parser = argparse.ArgumentParser(prog="lint_mentions")
    parser.add_argument(
        "--text-env",
        action="append",
        default=[],
        help="Environment variable holding text to scan.",
    )
    parser.add_argument(
        "--text-file",
        action="append",
        default=[],
        help="Path to a text file to scan.",
    )
    parser.add_argument(
        "--json-paths",
        nargs="*",
        default=[],
        help="Glob patterns or file paths of JSON metadata to scan.",
    )
    parser.add_argument(
        "--labels",
        action="append",
        default=[],
        help="Comma-separated or JSON-array list of PR labels.",
    )
    parser.add_argument(
        "--labels-env",
        action="append",
        default=[],
        help="Environment variable holding PR labels.",
    )
    args = parser.parse_args(argv)

    bypass = has_bypass_label(_resolve_labels(args))
    if bypass:
        print(AUDIT_MESSAGE)

    errors = _collect_errors(args, skip_text=bypass)
    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    if errors:
        print(
            f"Hint: maintainers may apply the '{BYPASS_LABEL}' label to "
            "authorize an upstream ping.",
            file=sys.stderr,
        )
    return 1 if errors else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
