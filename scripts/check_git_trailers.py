#!/usr/bin/env python3
"""Validate Git trailers and ``@mention`` hygiene for provenance workflows.

Stdlib-only: no third-party dependencies so it can run from any CI job or
local pre-commit hook. Raw ``@username`` mentions are rejected in commit
messages, PR bodies and JSON data files, while backticked handles
(`` `@user` ``) and bare emails are allowed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_FENCED_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-\[\]]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9._%+\-])@([A-Za-z0-9][A-Za-z0-9_-]*)")

_REPO_TRAILER_RE = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/?$")
_SHA_TRAILER_RE = re.compile(r"^[0-9a-f]{40}$")
_PURL_TRAILER_RE = re.compile(r"^pkg:[a-z0-9+.-]+/.+")
_REKOR_TRAILER_RE = re.compile(r"^[0-9]+$")

_TRAILER_NAMES = (
    "Upstream-Repo",
    "Upstream-Commit",
    "Package-PURL",
    "Rekor-Log-Index",
)


def _strip_code(text: str) -> str:
    """Remove fenced code blocks and inline code spans from ``text``."""
    text = _FENCED_RE.sub(" ", text)
    return _INLINE_CODE_RE.sub(" ", text)


def find_unquoted_mentions(text: str) -> list[str]:
    """Return unquoted ``@username`` mentions, ignoring emails and code spans."""
    if not isinstance(text, str) or not text:
        return []
    cleaned = _strip_code(text)
    cleaned = _EMAIL_RE.sub(" ", cleaned)
    return [match.group(0) for match in _MENTION_RE.finditer(cleaned)]


def _parse_trailers(message: str) -> dict[str, list[str]]:
    trailers: dict[str, list[str]] = {}
    for line in message.splitlines():
        stripped = line.strip()
        for name in _TRAILER_NAMES:
            prefix = f"{name}:"
            if stripped.lower().startswith(prefix.lower()):
                value = stripped[len(prefix) :].strip()
                trailers.setdefault(name, []).append(value)
    return trailers


def validate_commit_message(
    message: str, *, require_trailers: bool = False
) -> tuple[bool, list[str]]:
    """Validate a commit/PR message and its canonical Git trailers."""
    if not isinstance(message, str):
        return False, ["commit message must be a string"]

    errors: list[str] = []
    for mention in find_unquoted_mentions(message):
        errors.append(f"unquoted @mention found: {mention}")

    trailers = _parse_trailers(message)
    validators = {
        "Upstream-Repo": (
            _REPO_TRAILER_RE,
            "must be a https://github.com/<owner>/<repo> URL",
        ),
        "Upstream-Commit": (
            _SHA_TRAILER_RE,
            "must be a 40-char lowercase hex SHA",
        ),
        "Package-PURL": (_PURL_TRAILER_RE, "must be a valid pkg: PURL"),
        "Rekor-Log-Index": (_REKOR_TRAILER_RE, "must be digits"),
    }
    for name, (regex, hint) in validators.items():
        values = trailers.get(name)
        if not values:
            if require_trailers:
                errors.append(f"missing required trailer: {name}")
            continue
        for value in values:
            if not regex.match(value):
                errors.append(f"invalid trailer {name}: {value!r} {hint}")

    return (not errors, errors)


def _walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, Any]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")


def validate_json_data_hygiene(
    data_or_path: dict[str, Any] | Path,
) -> tuple[bool, list[str]]:
    """Reject unquoted ``@username`` mentions inside JSON data files/objects."""
    if isinstance(data_or_path, Path):
        try:
            data = json.loads(data_or_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, [f"failed to read {data_or_path}: {exc}"]
    else:
        data = data_or_path

    errors: list[str] = []
    for path, text in _walk_strings(data):
        for mention in find_unquoted_mentions(text):
            errors.append(f"unquoted @mention {mention} at {path}")
    return (not errors, errors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="check_git_trailers")
    parser.add_argument("--commit-msg-file")
    parser.add_argument("--commit-msg-env")
    parser.add_argument("--require-trailers", action="store_true")
    parser.add_argument("--json-paths", nargs="*", default=[])
    parser.add_argument("--pr-body-env")
    args = parser.parse_args(argv)

    errors: list[str] = []

    message = ""
    if args.commit_msg_file:
        message = Path(args.commit_msg_file).read_text(encoding="utf-8")
    elif args.commit_msg_env:
        message = os.environ.get(args.commit_msg_env, "")
    if message:
        _, msg_errors = validate_commit_message(
            message, require_trailers=args.require_trailers
        )
        errors.extend(msg_errors)

    if args.pr_body_env:
        body = os.environ.get(args.pr_body_env, "")
        if body:
            _, body_errors = validate_commit_message(body, require_trailers=False)
            errors.extend(body_errors)

    for pattern in args.json_paths:
        for path in sorted(Path().glob(pattern)):
            if path.is_file():
                _, json_errors = validate_json_data_hygiene(path)
                errors.extend(json_errors)

    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
