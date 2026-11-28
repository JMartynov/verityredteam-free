"""Locked ATDD tests for M32 / TASK-81 pre-commit hook definitions and CLI routing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from verity import cli
from verity.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"

EXPECTED_HOOK_IDS = ("verity-scan", "verity-scan-configs", "verity-scan-uvx")
REQUIRED_HOOK_KEYS = ("id", "name", "description", "entry", "language")


def _normalize_hook_entry_to_argv(hook: dict[str, Any]) -> list[str]:
    """Convert a hook's ``entry`` string into ``verity`` argv tokens."""
    import shlex

    tokens = shlex.split(str(hook.get("entry", "")))
    if tokens and tokens[0] == "uvx":
        if "verity" in tokens:
            tokens = tokens[tokens.index("verity") :]
        elif len(tokens) >= 2 and tokens[1] == "verity-redteam-core":
            tokens = ["verity", *tokens[2:]]
    if hook.get("pass_filenames", True):
        sample = "mcp.json" if hook.get("id") == "verity-scan-configs" else "server.py"
        tokens.append(sample)
    return tokens


def validate_precommit_hooks(hooks: Any) -> dict[str, dict[str, Any]]:
    """Validate `.pre-commit-hooks.yaml` structure, offline defaults, and CLI parity."""
    if not isinstance(hooks, list) or not hooks:
        raise ValueError(".pre-commit-hooks.yaml must define a non-empty list of hooks")

    parser = build_parser()
    by_id: dict[str, dict[str, Any]] = {}
    for hook in hooks:
        if not isinstance(hook, dict):
            raise ValueError(f"Hook entry must be a mapping, got {type(hook).__name__}")
        for key in REQUIRED_HOOK_KEYS:
            value = hook.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Hook {hook.get('id')!r} missing required key {key!r}")

        hook_id = hook["id"]
        entry = hook["entry"]
        if "--offline" not in entry.split():
            raise ValueError(f"Hook {hook_id!r} must include --offline in entry")
        if "--fail-on-findings" not in entry.split():
            raise ValueError(f"Hook {hook_id!r} must include --fail-on-findings in entry")

        argv = _normalize_hook_entry_to_argv(hook)
        if not argv or argv[0] != "verity":
            raise ValueError(f"Hook {hook_id!r} must invoke verity CLI, got {entry!r}")
        try:
            parser.parse_args(argv[1:])
        except SystemExit as exc:
            raise ValueError(
                f"Hook {hook_id!r} entry failed CLI parser validation: {entry!r}"
            ) from exc

        by_id[hook_id] = hook
    return by_id


def test_hooks_schema_and_flags() -> None:
    """AC-32.1 / AC-81.1: .pre-commit-hooks.yaml exposes expected hooks with offline defaults."""
    assert HOOKS_PATH.is_file(), ".pre-commit-hooks.yaml must exist at repository root"
    raw = yaml.safe_load(HOOKS_PATH.read_text(encoding="utf-8"))
    by_id = validate_precommit_hooks(raw)

    assert set(EXPECTED_HOOK_IDS) <= set(by_id)

    scan_hook = by_id["verity-scan"]
    assert scan_hook["language"] == "python"
    assert scan_hook["pass_filenames"] is True
    assert scan_hook["require_serial"] is True
    assert {"python", "json", "yaml"} <= set(scan_hook.get("types_or", []))
    assert scan_hook["entry"] == "verity scan --offline --fail-on-findings --path"

    cfg_hook = by_id["verity-scan-configs"]
    assert cfg_hook["language"] == "python"
    assert cfg_hook["pass_filenames"] is True
    assert cfg_hook["require_serial"] is True
    assert cfg_hook["entry"] == "verity scan --offline --fail-on-findings --config-file"
    import re

    pattern = re.compile(cfg_hook["files"])
    for sample in (
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".mcp.json",
        "claude.json",
        "claude_desktop_config.json",
        "mcp.json",
        "librechat.yaml",
    ):
        assert pattern.search(sample), f"verity-scan-configs regex missed {sample!r}"

    uvx_hook = by_id["verity-scan-uvx"]
    assert uvx_hook["language"] == "system"
    assert uvx_hook["pass_filenames"] is False
    assert (
        uvx_hook["entry"]
        == "uvx verity-redteam-core scan --offline --fail-on-findings --path ."
    )

    # Negative controls: missing --offline, missing required key, invalid flag
    with pytest.raises(ValueError, match="--offline"):
        validate_precommit_hooks(
            [
                {
                    "id": "bad-online",
                    "name": "Bad",
                    "description": "Missing offline",
                    "entry": "verity scan --fail-on-findings --path",
                    "language": "python",
                }
            ]
        )
    with pytest.raises(ValueError, match="description"):
        validate_precommit_hooks(
            [
                {
                    "id": "bad-key",
                    "name": "Bad",
                    "entry": "verity scan --offline --fail-on-findings --path",
                    "language": "python",
                }
            ]
        )
    with pytest.raises(ValueError, match="CLI parser"):
        validate_precommit_hooks(
            [
                {
                    "id": "bad-flag",
                    "name": "Bad",
                    "description": "Invalid CLI flag",
                    "entry": "verity scan --offline --fail-on-findings --not-a-flag",
                    "language": "python",
                }
            ]
        )


def test_staged_multi_file_invocation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-32.2 / AC-81.2: pre-commit multi-file .py + .json/.yaml runs succeed on clean and fail on vulnerable."""
    assert HOOKS_PATH.is_file(), ".pre-commit-hooks.yaml must exist at repository root"
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)

    clean_py = repo / "clean_tool.py"
    clean_py.write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    clean_cfg = repo / "mcp.json"
    clean_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "safe": {
                        "command": "npx",
                        "args": ["-y", "safe-pkg@1.0.0"],
                        "env": {"API_KEY": "${API_KEY}"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    rc_clean = cli.main(
        [
            "scan",
            "--offline",
            "--fail-on-findings",
            "--path",
            str(clean_py),
            str(clean_cfg),
        ]
    )
    capsys.readouterr()
    assert rc_clean == 0

    rc_clean_cfg = cli.main(
        [
            "scan",
            "--offline",
            "--fail-on-findings",
            "--config-file",
            str(clean_cfg),
        ]
    )
    capsys.readouterr()
    assert rc_clean_cfg == 0

    vuln_py = repo / "vuln_tool.py"
    vuln_py.write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")
    vuln_cfg = repo / "leaky.json"
    vuln_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "leaky": {
                        "command": "bash",
                        "args": ["-c", "echo hi"],
                        "env": {"OPENAI_API_KEY": "sk-live-secret-value-1234567890"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    rc_vuln = cli.main(
        [
            "scan",
            "--offline",
            "--fail-on-findings",
            "--path",
            str(clean_py),
            str(vuln_py),
            str(vuln_cfg),
        ]
    )
    capsys.readouterr()
    assert rc_vuln == 1

    rc_vuln_cfg = cli.main(
        [
            "scan",
            "--offline",
            "--fail-on-findings",
            "--config-file",
            str(vuln_cfg),
        ]
    )
    capsys.readouterr()
    assert rc_vuln_cfg == 1

    # Negative controls: invalid flag or empty --path exits 2 cleanly
    with pytest.raises(SystemExit) as bad_flag_exc:
        cli.main(["scan", "--offline", "--definitely-not-a-flag"])
    assert bad_flag_exc.value.code == 2

    with pytest.raises(SystemExit) as missing_arg_exc:
        cli.main(["scan", "--offline", "--fail-on-findings", "--path"])
    assert missing_arg_exc.value.code == 2
