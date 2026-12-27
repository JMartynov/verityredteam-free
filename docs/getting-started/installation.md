# Installation

Verity runs on macOS, Linux, and Windows, with first-class support for developer laptops, CI runners, air-gapped environments, and security research workstations. Choose the path that matches your environment, then wire the IDE client of your choice to the shared MCP server.

---

## Customer Environment Selector Guide

| Environment | Recommended install | Why | Key flags |
|---|---|---|---|
| Developer workstation | `brew` or `uvx` | Isolated env, fast updates, zero global pollution | `verity scan --path .` |
| CI/CD pipeline | `pip` or container | Pinned versions, deterministic cache | `--fail-on-findings --format json` |
| Air-gapped / regulated | Source or offline wheel | Full artifact control | `--offline` |
| Security researcher | `uv tool` or source | Isolated env, editable checkout | `--target ... --demo` |
| Zero-Python workstation | Standalone `verity-mcp` binary | Single PyApp executable, zero Python/venv setup | `verity-mcp setup` |

### Prerequisites

- Python 3.12 or newer (<3.15) for pip, uvx, uv tool, and source installs.
- A supported IDE client for MCP integration.
- Optional: Docker 24+ only if you choose the container path.

~~~bash
$ python --version
Python 3.12.4
~~~

---

## Install with `uvx`

`uvx` runs Verity in an ephemeral environment, which is ideal for one-off scans and trying the CLI without modifying global state.

~~~bash
$ curl -LsSf https://astral.sh/uv/install.sh | sh
$ uvx verity-redteam-core scan --offline
$ uvx verity-redteam-core scan --path . --format terminal
# Legacy two-token form (equivalent):
$ uvx --from verity-redteam-core verity scan --offline
~~~

Pin a version in automation:

~~~bash
$ uvx verity-redteam-core==0.2.8 scan --path . --fail-on-findings
# Or with --from:
$ uvx --from verity-redteam-core==0.2.8 verity scan --path . --fail-on-findings
~~~

## Install with `pip`

Use a virtual environment or the CI runner's managed environment.

~~~bash
$ python -m venv .venv
$ source .venv/bin/activate
$ python -m pip install --upgrade pip
$ python -m pip install "verity-redteam-core==0.2.8"
$ verity scan --help
~~~

~~~bash
$ python -m pip install --upgrade verity-redteam-core
~~~

## Install with `uv tool`

`uv tool` installs an isolated CLI binary while keeping it on `PATH`.

~~~bash
$ uv tool install verity-redteam-core
$ uv tool list
verity-redteam-core v0.2.8

$ verity scan --help
~~~

Upgrade or uninstall:

~~~bash
$ uv tool upgrade verity-redteam-core
$ uv tool uninstall verity-redteam-core
~~~

## Install with Homebrew

Install Verity on macOS (Apple Silicon or Intel) or Linux (Linuxbrew) via the official tap [`JMartynov/homebrew-tap`](https://github.com/JMartynov/homebrew-tap).

### Prerequisites

- [Homebrew](https://brew.sh/) installed on macOS or Linux.
- **Zero Python or virtualenv management required:** `Formula/verity.rb` uses `Language::Python::Virtualenv` to build a self-contained virtualenv with `python@3.13`, `libyaml`, and pinned PyPI sdist SHA-256 resources, isolated from your system or project Python environments.

### Installation options

Two-step install (recommended for easy tap discovery and updates):

~~~bash
$ brew tap JMartynov/tap
$ brew install verity
~~~

Single-command install:

~~~bash
$ brew install JMartynov/tap/verity
~~~

### Verify the Homebrew installation

~~~bash
$ verity --version
verity 0.2.8
$ which verity
/opt/homebrew/bin/verity
$ brew test JMartynov/tap/verity
~~~

### First-run usage steps after installing via Homebrew

Run the zero-Docker offline self-test demo to verify SQLi, BOLA, NoSQLi, and code-injection checks end to end:

~~~bash
$ verity test --demo
~~~

Discover and audit local MCP clients (Claude Desktop, Cursor, VS Code, Windsurf, Cline, and more) either with default settings or strictly offline:

~~~bash
$ verity scan
$ verity scan --offline
~~~

Scan a project directory or MCP server repository (SAST + OSV advisories + typosquatting + CycloneDX SBOM export):

~~~bash
$ verity scan --path ./my-mcp-server
$ verity scan --offline --format cyclonedx --scanners vuln --output sbom.json
~~~

Gate brownfield repositories in CI with a deterministic baseline and severity threshold:

~~~bash
$ verity scan --path . --save-baseline .verity-baseline.json
$ verity scan --path . --baseline .verity-baseline.json --fail-on-new --fail-on-severity high
~~~

Run Verity as a local stdio MCP server for IDE agents:

~~~bash
$ verity serve
~~~

Add Verity to your client's `mcpServers` block. Because Homebrew symlinks `verity` into a standard `bin` directory (`/opt/homebrew/bin/verity` on Apple Silicon, `/usr/local/bin/verity` on Intel macOS, or `/home/linuxbrew/.linuxbrew/bin/verity` on Linux), GUI apps such as Claude Desktop and Cursor can launch it reliably without inheriting shell `pyenv` or `.venv` `PATH` configuration:

~~~json
{
  "mcpServers": {
    "verity": {
      "command": "verity",
      "args": ["serve"]
    }
  }
}
~~~

If a GUI app does not include Homebrew's `bin` directory in its launch environment, set `"command"` to the full path reported by `which verity` (for example `"/opt/homebrew/bin/verity"`).

### Upgrading, inspecting & uninstalling

~~~bash
$ brew update && brew upgrade verity
$ brew info JMartynov/tap/verity
$ brew uninstall verity
$ brew untap JMartynov/tap
~~~

> **Stage B (`Homebrew/homebrew-core`) Graduation:** Verity ships via `JMartynov/homebrew-tap` immediately. Graduation to `Homebrew/homebrew-core` requires meeting notability thresholds (≥75 stars / ≥30 forks for third-party submissions, or ≥225 stars / ≥90 forks for self-submissions) and validating Python 3.15 so `requires-python` can be lifted from `>=3.12,<3.15` to `>=3.12,<3.16`.

## Install standalone binaries (`verity-mcp`)

Download a self-contained [PyApp](https://github.com/ofek/pyapp) executable from [GitHub Releases](https://github.com/JMartynov/verityredteam-free/releases) when you want to run the MCP server or onboard a workstation without installing Python or `uv`. Each release publishes four platform binaries and `SHA256SUMS-binaries.txt`:

| Platform | Binary artifact | Notes |
| --- | --- | --- |
| macOS (Apple Silicon) | `verity-mcp-darwin-arm64` | Ad-hoc codesigned |
| macOS (Intel) | `verity-mcp-darwin-amd64` | Ad-hoc codesigned |
| Windows (`x86_64`) | `verity-mcp-windows-amd64.exe` | Native Windows executable |
| Linux (`x86_64`) | `verity-mcp-linux-amd64` | GNU/Linux executable |

Verify the checksum and install on macOS/Linux:

~~~bash
$ sha256sum -c SHA256SUMS-binaries.txt --ignore-missing
$ chmod +x verity-mcp-darwin-arm64
$ mv verity-mcp-darwin-arm64 /usr/local/bin/verity-mcp
~~~

Available `verity-mcp` subcommands:

~~~bash
# Initialise Verity (`verity init`) and create Desktop Start/Stop HTTP launcher scripts
$ verity-mcp setup

# Run the MCP server over stdio (also the default when invoked without arguments)
$ verity-mcp stdio

# Run the loopback HTTP MCP server (defaults to 127.0.0.1:8000)
$ verity-mcp http --host 127.0.0.1 --port 8000
~~~

`verity-mcp setup` forwards onboarding flags (`--all-clients`, `--workspace`, `--non-interactive`, `-y`/`--yes`, `--register-mcp`, `--auto-approve`) to `verity init` and generates `Start-Verity-HTTP.command` / `Stop-Verity-HTTP.command` (macOS/Linux) and `Start-Verity-HTTP.bat` / `Stop-Verity-HTTP.bat` (Windows) on your Desktop unless `--skip-desktop-scripts` is passed.

## Install with Docker

Run Verity from the official Python 3.12 image and mount the working directory for scanning.

~~~bash
$ docker run --rm \
    -v "$PWD:/work" \
    -w /work \
    python:3.12-slim \
    sh -c "pip install verity-redteam-core==0.2.8 && verity scan --path . --format json"
~~~

For CI, pin the image digest instead of the tag.

## Install in CI/CD & Pre-Commit

### GitHub Actions (`JMartynov/verity-scan-action@v1`)

Add the official composite action to `.github/workflows/verity.yml` for cached `uv` execution, `$GITHUB_STEP_SUMMARY` reports, and optional brownfield `diff-pr: "true"` gating:

~~~yaml
steps:
  - uses: actions/checkout@v5
  - uses: JMartynov/verity-scan-action@v1
    with:
      fail-on-severity: HIGH
~~~

Single-repo SARIF v2.1.0 upload (`github/codeql-action/upload-sarif@v4`) runs in Free without `verity-pro`; supply `verity-pro` via `extra-packages` for `[Pro]` fleet governance, PR baseline drift, and signed compliance bundles. See the [GitHub Action & Pre-Commit guide](../ci/github-actions.md) for all 14 inputs, 8 outputs, and workflow recipes.

### Official Pre-Commit Hooks (`.pre-commit-hooks.yaml`)

Add Verity to `.pre-commit-config.yaml` (all hooks run `--offline` in `<1s` on staged files; see [Companion Pre-Commit Hooks](../ci/github-actions.md#companion-pre-commit-hooks)):

~~~yaml
repos:
  - repo: https://github.com/JMartynov/verityredteam-free
    rev: v0.2.8
    hooks:
      - id: verity-scan
      # Optional:
      # - id: verity-scan-configs
      # - id: verity-scan-uvx
~~~

## Install from source

Use this path for air-gapped builds, contribution, or deep inspection.

~~~bash
$ git clone https://github.com/JMartynov/verityredteam-free.git
$ cd verityredteam-free
$ uv sync
$ uv run verity scan --help
~~~

Build an offline wheel for transfer:

~~~bash
$ uv build
$ ls dist
verity_redteam_core-0.2.8-py3-none-any.whl
~~~

## Verify the installation

~~~bash
$ verity scan --offline
$ verity test --demo
$ python -c "import verity; print(verity.__version__)"
0.2.8
~~~

---

## MCP client discovery paths

| Client | macOS | Linux | Windows |
|---|---|---|---|
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` | `~/.config/Claude/claude_desktop_config.json` | `%APPDATA%\Claude\claude_desktop_config.json` |
| Cursor | `~/Library/Application Support/Cursor/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | `~/.config/Cursor/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | `%APPDATA%\Cursor\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `~/.codeium/windsurf/mcp_config.json` | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` |
| VS Code | `~/Library/Application Support/Code/User/mcp.json` | `~/.config/Code/User/mcp.json` | `%APPDATA%\Code\User\mcp.json` |
| Cline | `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | `%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json` |
| Continue | `~/.continue/config.json` | `~/.continue/config.json` | `%USERPROFILE%\.continue\config.json` |
| Zed | `~/.zed/settings.json` | `~/.config/zed/settings.json` | `%APPDATA%\Zed\settings.json` |

### Shared MCP server entry

Most clients accept the same command block. Adapt the key name where required (`mcpServers`, `context_servers`, or IDE-specific schema).

~~~json
{
  "mcpServers": {
    "verity": {
      "command": "verity",
      "args": ["serve", "--transport", "stdio"]
    }
  }
}
~~~

For Continue:

~~~json
{
  "mcpServers": [
    {
      "name": "verity",
      "command": "verity",
      "args": ["serve", "--transport", "stdio"]
    }
  ]
}
~~~

For Zed:

~~~json
{
  "context_servers": {
    "verity": {
      "command": {
        "path": "verity",
        "args": ["serve", "--transport", "stdio"]
      }
    }
  }
}
~~~

---

## Troubleshooting FAQ

### 1. `uvx: command not found`

~~~bash
$ uvx --from verity-redteam-core verity scan --offline
zsh: command not found: uvx
~~~

Install uv and reopen the shell so `~/.local/bin` is on `PATH`.

~~~bash
$ curl -LsSf https://astral.sh/uv/install.sh | sh
$ exec "$SHELL"
$ uvx --from verity-redteam-core verity scan --offline
~~~

### 2. Permission denied writing an MCP config

Add the `verity` server entry directly to the client JSON config. If the file or directory is not writable:

~~~bash
$ verity scan --config-file "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
error: permission denied: /Users/dev/Library/Application Support/Claude/claude_desktop_config.json
~~~

Fix ownership or run the client once so it creates the directory, then retry.

~~~bash
$ mkdir -p "$HOME/Library/Application Support/Claude"
$ chmod u+rw "$HOME/Library/Application Support/Claude"
$ verity scan --config-file "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
~~~

### 3. Python version mismatch

~~~bash
$ python -m pip install verity-redteam-core
ERROR: Package 'verity-redteam-core' requires a different Python: 3.9.6 not in '>=3.12,<3.15'
~~~

Use a supported interpreter explicitly.

~~~bash
$ uv python install 3.12
$ uv venv --python 3.12
$ uv pip install verity-redteam-core
$ verity scan --help
~~~

### 4. Homebrew tap not found or outdated metadata

~~~bash
$ brew install verity
Error: No available formula with the name "verity".
~~~

Tap the repository and refresh Homebrew's tap metadata:

~~~bash
$ brew tap JMartynov/tap
$ brew update
$ brew install verity
$ verity --version
~~~

If `brew upgrade verity` reports that the latest version is already installed right after a new PyPI release, run `brew update && brew upgrade verity` to pull the updated `Formula/verity.rb`.

### 5. Docker daemon unavailable

~~~bash
$ docker run --rm python:3.12-slim verity scan --offline
Cannot connect to the Docker daemon at unix:///var/run/docker.sock.
~~~

Start Docker and retry.

~~~bash
$ docker run --rm \
    -v "$PWD:/work" \
    -w /work \
    python:3.12-slim \
    sh -c "pip install verity-redteam-core==0.2.8 && verity scan --path . --format json"
~~~

### 6. IDE does not list `verity` as an MCP server

~~~bash
$ verity serve --transport stdio
error: command not found in client PATH
~~~

GUI desktop apps often do not inherit shell `PATH` entries from `pyenv`, `uv`, or `.venv` activations. Use the absolute Homebrew path (`/opt/homebrew/bin/verity` on Apple Silicon macOS, `/usr/local/bin/verity` on Intel macOS, `/home/linuxbrew/.linuxbrew/bin/verity` on Linux) or the path returned by `which verity`:

~~~bash
$ which verity
/opt/homebrew/bin/verity
~~~

~~~json
{
  "mcpServers": {
    "verity": {
      "command": "/opt/homebrew/bin/verity",
      "args": ["serve"]
    }
  }
}
~~~

Restart the IDE, then confirm discovery with a manual stdio handshake:

~~~bash
$ printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"manual","version":"1.0.0"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | verity serve --transport stdio
~~~

The response lists the four unified tools: `verity_security_scan`, `verity_database_guard`, `verity_database_oracle`, and `verity_remediation_ops`.

### 7. Air-gapped or offline environments

Pass `--offline` (or set `VERITY_OFFLINE=1`) so `verity scan` disables remote snapshot fetching and relies strictly on the bundled fingerprint and OSV caches:

~~~bash
$ verity scan --offline
$ verity scan --path ./my-mcp-server --offline
~~~

---

## Uninstall

~~~bash
$ uv tool uninstall verity-redteam-core
$ brew uninstall verity
$ brew untap JMartynov/tap
$ python -m pip uninstall -y verity-redteam-core
~~~

Remove any `verity` entry from the MCP config paths listed above, then restart the IDE client.
