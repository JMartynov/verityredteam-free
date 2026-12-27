#!/usr/bin/env python3
"""Deterministic embargo state-machine validator for disclosure workflows.

Stdlib-only, offline, and pure: enforces the coordinated vulnerability
disclosure state machine, human-review / PVR preflight gates, and
``@mention`` hygiene for disclosure templates.

State machine::

    not-applicable -> pending-triage -> embargoed -> disclosed
                                                   -> metadata-issue-opened
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent

VALID_STATES: tuple[str, ...] = (
    "not-applicable",
    "pending-triage",
    "embargoed",
    "disclosed",
    "metadata-issue-opened",
)

ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "not-applicable": ("pending-triage",),
    "pending-triage": ("embargoed",),
    "embargoed": ("disclosed", "metadata-issue-opened"),
    "disclosed": (),
    "metadata-issue-opened": (),
}

REVIEW_GATED_STATES: frozenset[str] = frozenset({"disclosed", "metadata-issue-opened"})


def _load_mentions_helper() -> Callable[[str], list[str]]:
    """Load ``find_disallowed_mentions`` from the sibling mention linter.

    Falls back to ``find_unquoted_mentions`` from ``check_git_trailers.py``
    when the linter cannot be imported.
    """
    lint_path = _SCRIPT_DIR / "lint_mentions.py"
    if lint_path.is_file():
        spec = importlib.util.spec_from_file_location(
            "lint_mentions", lint_path
        )
        if spec is not None and spec.loader is not None:
            try:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                finder = getattr(module, "find_disallowed_mentions", None)
                if callable(finder):
                    return finder
            except Exception:  # pragma: no cover - defensive fallback
                pass
    spec = importlib.util.spec_from_file_location(
        "check_git_trailers", _SCRIPT_DIR / "check_git_trailers.py"
    )
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise ImportError("unable to load scripts/check_git_trailers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.find_unquoted_mentions


find_disallowed_mentions = _load_mentions_helper()
# Backwards-compatible alias for callers that imported the old name.
find_unquoted_mentions = find_disallowed_mentions


def _walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield ``(json_path, text)`` for every string embedded in ``value``."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")


def _mention_errors(data: Any, *, source: str) -> list[str]:
    """Return errors for any unquoted ``@mention`` found in ``data``."""
    errors: list[str] = []
    for path, text in _walk_strings(data):
        for mention in find_disallowed_mentions(text):
            errors.append(f"unquoted @mention {mention} at {source}{path[1:]}")
    return errors


def _gate_errors(record: dict[str, Any], security_md_path: Path | None) -> list[str]:
    """Return errors for the human-review and PVR preflight gates."""
    errors: list[str] = []
    reviewer = record.get("human_reviewed_by")
    if not isinstance(reviewer, str) or not reviewer.strip():
        errors.append(
            "disclosure states require a non-empty 'human_reviewed_by' sign-off"
        )
    preflight = record.get("pvr_preflight")
    if not isinstance(preflight, dict):
        errors.append("disclosure states require a 'pvr_preflight' object")
    else:
        if preflight.get("security_md_present") is not True:
            errors.append("pvr_preflight.security_md_present must be true")
        if preflight.get("pvr_enabled") is not True:
            errors.append("pvr_preflight.pvr_enabled must be true")
    if security_md_path is not None and not security_md_path.is_file():
        errors.append(f"SECURITY.md not found at {security_md_path}")
    return errors


def validate_transition(
    from_state: str,
    to_state: str,
    *,
    record: dict[str, Any] | None = None,
    security_md_path: Path | None = None,
) -> tuple[bool, list[str]]:
    """Validate a single embargo state transition.

    Returns ``(ok, errors)``; ``errors`` is empty when ``ok`` is ``True``.
    """
    errors: list[str] = []
    if from_state not in ALLOWED_TRANSITIONS:
        errors.append(f"unknown embargo state: {from_state!r}")
    if to_state not in VALID_STATES:
        errors.append(f"unknown embargo state: {to_state!r}")
    if errors:
        return False, errors

    allowed = ALLOWED_TRANSITIONS[from_state]
    if to_state not in allowed:
        errors.append(
            f"illegal embargo transition {from_state!r} -> {to_state!r}; "
            f"allowed next states: {sorted(allowed) or ['<none>']}"
        )

    if to_state in REVIEW_GATED_STATES:
        errors.extend(_gate_errors(record or {}, security_md_path))

    if record:
        errors.extend(_mention_errors(record, source="record"))

    return (not errors, errors)


def validate_record(
    record: Any, *, security_md_path: Path | None = None
) -> tuple[bool, list[str]]:
    """Validate a JSON record describing one embargo state transition."""
    if not isinstance(record, dict):
        return False, ["record must be a JSON object"]
    from_state = record.get("from_state")
    to_state = record.get("to_state")
    if not isinstance(from_state, str) or not isinstance(to_state, str):
        return False, ["record requires string 'from_state' and 'to_state'"]
    return validate_transition(
        from_state, to_state, record=record, security_md_path=security_md_path
    )


def check_template_text(text: str, *, source: str) -> tuple[bool, list[str]]:
    """Validate that ``text`` contains no unquoted ``@username`` mentions."""
    mentions = find_disallowed_mentions(text)
    errors = [f"unquoted @mention {m} in {source}" for m in mentions]
    return (not errors, errors)


def check_template_paths(paths: Sequence[Path]) -> tuple[bool, list[str]]:
    """Validate template files/directories for ``@mention`` hygiene."""
    errors: list[str] = []
    for path in paths:
        targets = sorted(path.rglob("*.md")) if path.is_dir() else [path]
        for target in targets:
            if not target.is_file():
                errors.append(f"template file not found: {target}")
                continue
            _, errs = check_template_text(
                target.read_text(encoding="utf-8"), source=str(target)
            )
            errors.extend(errs)
    return (not errors, errors)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: validate embargo transitions and template hygiene."""
    parser = argparse.ArgumentParser(prog="check_embargo")
    parser.add_argument("--record", action="append", default=[])
    parser.add_argument("--from-state")
    parser.add_argument("--to-state")
    parser.add_argument("--human-reviewed-by")
    parser.add_argument("--pvr-preflight-ok", action="store_true")
    parser.add_argument("--security-md", default="SECURITY.md")
    parser.add_argument("--skip-security-md-check", action="store_true")
    parser.add_argument("--check-templates", nargs="*", default=[])
    args = parser.parse_args(argv)

    security_md_path: Path | None = (
        None if args.skip_security_md_check else Path(args.security_md)
    )
    errors: list[str] = []

    if args.from_state or args.to_state:
        record: dict[str, Any] = {
            "from_state": args.from_state or "",
            "to_state": args.to_state or "",
            "human_reviewed_by": args.human_reviewed_by or "",
            "pvr_preflight": {
                "security_md_present": bool(args.pvr_preflight_ok),
                "pvr_enabled": bool(args.pvr_preflight_ok),
            },
        }
        _, errs = validate_transition(
            record["from_state"],
            record["to_state"],
            record=record,
            security_md_path=security_md_path,
        )
        errors.extend(errs)

    for record_path_str in args.record:
        record_path = Path(record_path_str)
        try:
            data = json.loads(record_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"failed to read record {record_path}: {exc}")
            continue
        records = data if isinstance(data, list) else [data]
        for index, entry in enumerate(records):
            _, errs = validate_record(entry, security_md_path=security_md_path)
            errors.extend(f"{record_path}[{index}]: {e}" for e in errs)

    if args.check_templates:
        _, errs = check_template_paths([Path(p) for p in args.check_templates])
        errors.extend(errs)

    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
