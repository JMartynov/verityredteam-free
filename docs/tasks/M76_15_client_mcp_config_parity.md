---
task_id: M76
alias: TASK-133-FREE
title: "15-Client MCP Config Parity & Zed Command Unwrapping"
status: Done
priority: High (P0)
size: S
estimate_days: 1
board:
  project_number: 5
target_repos: [verityredteam-free]
free_pro_boundary: "Free: full 15-client cross-OS config discovery (`~/.config/claude-desktop/config.json`, Windows Zed/Goose paths, nested `command` dict unwrapping for Zed & VS Code/Copilot, and `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR`). Pro: enterprise MDM/fleet aggregation."
acceptance_tiers: [unit, ruff]
---

# M76 (`TASK-133-FREE`): 15-Client MCP Config Parity & Zed Command Unwrapping

## 1. Purpose & Architectural Decisions

- **Problem**: Auditing `src/verity/discovery/config_scanner.py` against the 15-client MCP config matrix (and `mcp-fingerprints`'s `config_scanner.py`) revealed four parity/correctness gaps:
  1. **Zed `command` dict bug** (`config_scanner.py:452-456`): `context_servers` is extracted at `L410`, but `parse_config_file` sets `command = spec.get("command") or spec.get("cmd")` without unwrapping Zed's `command: {"path": ..., "args": ..., "env": ...}` dict. `DiscoveredServerConfig.command` becomes a `dict` instead of `str`, crashing downstream consumers (`auditor.py:259` `config.command.lower()`, `transports/stdio.py:68` `subprocess.Popen`).
  2. **VS Code / Copilot nested `command` dict** (`config_scanner.py:452`): nested `command: {"command": ..., "args": ..., "env": ...}` dicts are not unwrapped either.
  3. **Missing Windows & differing Linux paths**:
     - Claude Desktop Linux (`L211-213`): checks `~/.config/Claude/claude_desktop_config.json` instead of `~/.config/claude-desktop/config.json` (can keep legacy path as fallback).
     - Zed (`L302`): missing Windows `%LOCALAPPDATA%\Zed\settings.json`.
     - Goose (`L323-324`): missing Windows `%LOCALAPPDATA%\goose\config.yaml`.
  4. **Cursor workspace scoping** (`L311`): `<cwd>/.cursor/mcp.json` is registered only under `ClientType.WORKSPACE` rather than `ClientType.CURSOR`, so `--client cursor` skips project-local Cursor configs.
- **Reference Baseline**: Align path definitions and schema unwrapping with `/Users/ivan/Project/3t.tools.intellij/mcp-fingerprints/src/mcp_fingerprints/config_scanner.py`.

## 2. Target Files

| File | Change |
| :--- | :--- |
| `src/verity/discovery/config_scanner.py` | Unwrap nested `command` dicts for Zed (`path`/`args`/`env`) and VS Code/Copilot (`command`/`args`/`env`); add `~/.config/claude-desktop/config.json` (Linux), `%LOCALAPPDATA%\Zed\settings.json` (Windows), `%LOCALAPPDATA%\goose\config.yaml` (Windows); include `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR` (deduplicated with `WORKSPACE`). |
| `tests/unit/test_config_scanner_parity.py` | Unit tests covering all 15 clients across macOS/Linux/Windows paths, Zed `context_servers` nested `command` dict unwrapping (ensuring `command` is `str`), VS Code `servers` nested dict unwrapping, and `--client cursor` project-local discovery. |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-76.1` | Zed `context_servers` entries with `command: {"path": ..., "args": [...], "env": {...}}` produce `DiscoveredServerConfig` with `command: str`, merged `args`, and merged `env`, without crashing `auditor.py` or `stdio.py`. | Negative control: malformed or empty `command` dict fails cleanly without raising `AttributeError` on `.lower()`. | `unit` | `tests/unit/test_config_scanner_parity.py::test_zed_nested_command_unwrapping` |
| `AC-76.2` | Claude Desktop Linux (`~/.config/claude-desktop/config.json`), Zed Windows (`%LOCALAPPDATA%\Zed\settings.json`), and Goose Windows (`%LOCALAPPDATA%\goose\config.yaml`) are included in client path resolution. | Paired control: non-existent paths are skipped cleanly. | `unit` | `tests/unit/test_config_scanner_parity.py::test_15_client_os_path_parity` |
| `AC-76.3` | VS Code / Copilot nested `command` dicts are unwrapped and `<cwd>/.cursor/mcp.json` is discovered when filtering by `ClientType.CURSOR` without duplicate entries in `scan_all()`. | Control: `scan_all()` deduplicates shared paths across `CURSOR` and `WORKSPACE`. | `unit` | `tests/unit/test_config_scanner_parity.py::test_cursor_and_vscode_parity` |
| `AC-76.4` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_config_scanner_parity.py -v
uv run pytest tests/
uv run ruff check src tests
```

## 5. Execution Checklist

- [x] `AC-76.1` implemented (Zed `command` dict unwrapping in `src/verity/discovery/config_scanner.py`)
- [x] `AC-76.2` implemented (Linux Claude Desktop + Windows Zed/Goose paths)
- [x] `AC-76.3` implemented (VS Code nested `command` unwrapping + `ClientType.CURSOR` project `.cursor/mcp.json` deduplication)
- [x] `AC-76.4` verified green (`ruff` + full `pytest`)
