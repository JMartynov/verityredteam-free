# Verity RedTeam Free (`verity-redteam-core`)

[![PyPI](https://img.shields.io/pypi/v/verity-redteam-core.svg)](https://pypi.org/project/verity-redteam-core/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://pypi.org/project/verity-redteam-core/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/JMartynov/verityredteam-free/actions/workflows/ci.yml/badge.svg)](https://github.com/JMartynov/verityredteam-free/actions/workflows/ci.yml)

Catch poisoned MCP servers, leaked workstation secrets, prompt-injected SQL, and remote code execution hidden inside AI agent tools — before your IDE agent runs them.
Offline, deterministic, zero Docker, zero API keys, Apache-2.0.

[![Docs](https://img.shields.io/badge/docs-live%20portal-009688.svg)](https://jmartynov.github.io/verityredteam-free/)

**[Documentation Portal](https://jmartynov.github.io/verityredteam-free/)** — [Quickstart](https://jmartynov.github.io/verityredteam-free/latest/getting-started/quickstart/) · [CLI Reference](https://jmartynov.github.io/verityredteam-free/latest/cli/reference/) · [Rule Catalog](https://jmartynov.github.io/verityredteam-free/latest/rules/catalog/) · [SQL Guard](https://jmartynov.github.io/verityredteam-free/latest/guards/sql-security-guard/) · [IDE MCP Server](https://jmartynov.github.io/verityredteam-free/latest/mcp/server-and-ides/) · [Roadmap](https://jmartynov.github.io/verityredteam-free/latest/roadmap/)

![Verity RedTeam Free Terminal Demo](docs/assets/demo.gif)

## Install & 5-Second Quickstart

End users install straight from PyPI or Homebrew (macOS & Linux):

```bash
uvx verity-redteam-core scan
brew install JMartynov/tap/verity
pip install verity-redteam-core
uvx --from verity-redteam-core verity scan
```

### Install via Homebrew Tap (macOS & Linux)

No local Python or virtualenv setup is required: [`JMartynov/homebrew-tap`](https://github.com/JMartynov/homebrew-tap) builds an isolated Homebrew virtualenv (`python@3.13` + `libyaml`) with pinned PyPI sdist SHA-256 checksums and places `verity` directly on your `PATH`.

```bash
# Two-step install (recommended for easy discovery and updates)
brew tap JMartynov/tap
brew install verity

# Or single-command install
brew install JMartynov/tap/verity

# Verify installation
verity --version
which verity
brew test JMartynov/tap/verity
```

First-run checks, SBOM export, CI baselines, upgrades (`brew update && brew upgrade verity`), uninstall steps, and GUI IDE `PATH` tips (`/opt/homebrew/bin/verity` on Apple Silicon, `/usr/local/bin/verity` on Intel macOS, `/home/linuxbrew/.linuxbrew/bin/verity` on Linux) live in the [Homebrew installation guide](docs/getting-started/installation.md#install-with-homebrew).

<details>
<summary>Install from source (contributors)</summary>

Contributors can build the wheel from a clone:

```bash
git clone https://github.com/JMartynov/verityredteam-free.git
cd verityredteam-free
uv build
pip install dist/*.whl
```

</details>

### Container Image (GHCR)

A multi-arch container image is published to GitHub Container Registry:

```bash
docker run --rm ghcr.io/jmartynov/verity-redteam-core:0.5.0 scan
```

### Standalone Binaries (`verity-mcp`, Zero Python Required)

Self-contained PyApp executables are published on [GitHub Releases](https://github.com/JMartynov/verityredteam-free/releases) with SHA-256 checksums (`SHA256SUMS-binaries.txt`) for workstations without Python or `uv`:

| Platform | Binary artifact |
| --- | --- |
| macOS (Apple Silicon) | `verity-mcp-darwin-arm64` |
| macOS (Intel) | `verity-mcp-darwin-amd64` |
| Windows (`x86_64`) | `verity-mcp-windows-amd64.exe` |
| Linux (`x86_64`) | `verity-mcp-linux-amd64` |

```bash
# Initialise Verity and create Desktop Start/Stop HTTP launcher scripts
verity-mcp setup

# Run the MCP server over stdio (default when invoked with no subcommand)
verity-mcp stdio

# Run the loopback HTTP MCP server
verity-mcp http --host 127.0.0.1 --port 8000
```

See the [Installation Guide](docs/getting-started/installation.md#install-standalone-binaries-verity-mcp) and [CLI Reference](docs/cli/reference.md#verity-mcp-standalone-binary-launcher) for platform setup, checksum verification, and IDE registration flags.

Run your first three checks in five seconds:

```bash
verity scan
verity test --demo
verity test --sql "SELECT id FROM users; DROP TABLE users;--"
```

- `verity scan` — discovers and statically scans local AI client configs, MCP tool schemas, and Python MCP source, with credential scrubbing.
- `verity test` — deterministically probes `stdio` or `HTTP/SSE` MCP servers, validates SQL, and runs in-memory demo targets.
- `verity serve` — a zero-framework JSON-RPC 2.0 MCP server that lets your IDE agent audit itself.

## 6 Real Customer Pain Points & Verified Solutions

Every scenario below shows the exact command you run, a verbatim output captured from an
empty container (see [`tests/e2e_containers/README.md`](tests/e2e_containers/README.md)),
and how that output removes risk from your workflow.

### 1. Shadow MCP Servers, Plaintext Secrets & Known CVEs on Developer Laptops

**The Problem:** Developers silently install shadow MCP servers. Plaintext API keys sit in
`~/.cursor/mcp.json`, the Claude Desktop config, and Continue YAML, and vulnerable packages
such as `mcp-remote@0.1.15` are exposed to OS command injection (CVE-2025-6514).

**What You Run:**

```bash
verity scan
verity scan --config-file ~/.cursor/mcp.json --fail-on-findings
verity scan --config-file ~/.cursor/mcp.json --format json --output scan.json
```

**Verified Result:** `verity scan` on a clean workstation with three discovered configs:

```text
Verity Scan Report
         Summary          
┏━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Metric         ┃ Value ┃
┡━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Scanned files  │     3 │
│ Total findings │    18 │
│ Duration (ms)  │   0.0 │
│ CRITICAL       │     0 │
│ HIGH           │    11 │
│ MEDIUM         │     7 │
│ LOW            │     0 │
│ INFO           │     0 │
└────────────────┴───────┘
                                              Findings                                              
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Rule                            ┃ Title                    ┃ Location                 ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.config/Claude/cl… │
│          │                                 │ Configuration:           │                          │
│          │                                 │ GITHUB_TOKEN             │                          │
│  MEDIUM  │ SEC-STATIC-UNPINNED-PACKAGE     │ Unpinned MCP Package     │ /root/.config/Claude/cl… │
│          │                                 │ Execution                │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ OPENAI_API_KEY           │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ DATABASE_PASSWORD        │                          │
│  MEDIUM  │ SEC-STATIC-UNSAFE-SHELL-WRAPPER │ Direct Shell Execution   │ /root/.cursor/mcp.json:- │
│          │                                 │ Wrapper                  │                          │
│  MEDIUM  │ SEC-STATIC-UNPINNED-PACKAGE     │ Unpinned MCP Package     │ /root/.cursor/mcp.json:- │
│          │                                 │ Execution                │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ DATABASE_URL             │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ CUSTOM_FIELD             │                          │
│  MEDIUM  │ SEC-STATIC-UNPINNED-PACKAGE     │ Unpinned MCP Package     │ /root/.cursor/mcp.json:- │
│          │                                 │ Execution                │                          │
│  HIGH    │ VULN-CVE-2025-6514              │ Known Vulnerability:     │ /root/.cursor/mcp.json:- │
│          │                                 │ mcp-remote exposed to OS │                          │
│          │                                 │ command injection via    │                          │
│          │                                 │ untrusted MCP server     │                          │
│          │                                 │ connections              │                          │
│  HIGH    │ VULN-GHSA-6xpm-ggf7-wc3p        │ Known Vulnerability:     │ /root/.cursor/mcp.json:- │
│          │                                 │ mcp-remote exposed to OS │                          │
│          │                                 │ command injection via    │                          │
│          │                                 │ untrusted MCP server     │                          │
│          │                                 │ connections              │                          │
│  MEDIUM  │ SEC-STATIC-UNPINNED-PACKAGE     │ Unpinned MCP Package     │ /root/.cursor/mcp.json:- │
│          │                                 │ Execution                │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ AWS_ACCESS_KEY_ID        │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ AWS_SECRET_ACCESS_KEY    │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.cursor/mcp.json:- │
│          │                                 │ Configuration:           │                          │
│          │                                 │ PRIVATE_KEY_PEM          │                          │
│  MEDIUM  │ SEC-STATIC-UNPINNED-PACKAGE     │ Unpinned MCP Package     │ /root/.cursor/mcp.json:- │
│          │                                 │ Execution                │                          │
│  HIGH    │ SEC-STATIC-SECRET-IN-CONFIG     │ Plaintext Secret in      │ /root/.continue/config.… │
│          │                                 │ Configuration: API_KEY   │                          │
│  MEDIUM  │ SEC-STATIC-UNSAFE-SHELL-WRAPPER │ Direct Shell Execution   │ /root/.continue/config.… │
│          │                                 │ Wrapper                  │                          │
└──────────┴─────────────────────────────────┴──────────────────────────┴──────────────────────────┘
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
```

<details>
<summary>Machine-readable JSON findings (secrets redacted as <code>****</code>)</summary>

```json
{
  "summary": {
    "scanned_files_count": 3,
    "total_findings": 8,
    "scan_duration_ms": 0.0,
    "error_count": 0,
    "severity_counts": { "CRITICAL": 0, "HIGH": 6, "MEDIUM": 2, "LOW": 0, "INFO": 0 }
  },
  "findings": [
    {
      "rule_id": "SEC-STATIC-SECRET-IN-CONFIG",
      "cwe_id": "",
      "severity": "HIGH",
      "title": "Plaintext Secret in Configuration: GITHUB_TOKEN",
      "message": "Env variable 'GITHUB_TOKEN' contains unredacted credential. (GITHUB_TOKEN=****)",
      "file_path": "/root/.config/Claude/claude_desktop_config.json",
      "line_number": "-",
      "remediation": "Replace hardcoded value with reference '${GITHUB_TOKEN}'."
    },
    {
      "rule_id": "VULN-CVE-2025-6514",
      "cwe_id": "CVE-2025-6514",
      "severity": "HIGH",
      "title": "Known Vulnerability: mcp-remote exposed to OS command injection via untrusted MCP server connections",
      "message": "mcp-remote is exposed to OS command injection when connecting to untrusted MCP servers due to crafted input from the authorization_endpoint response URL (Matched version 0.1.15 in advisory CVE-2025-6514)",
      "file_path": "/root/.cursor/mcp.json",
      "line_number": "-",
      "remediation": "Upgrade to fixed version or apply sandbox."
    }
  ],
  "scanned_files": [
    "/root/.config/Claude/claude_desktop_config.json",
    "/root/.continue/config.yaml",
    "/root/.cursor/mcp.json"
  ]
}
```

</details>

**How It Solves Your Pain Point:** One offline command audits every supported client
config, masks plaintext secrets as `****`, flags raw shell wrappers such as `bash`/`sh`,
and matches installed MCP package versions against known CVEs and advisories. Add
`--fail-on-findings` to make a leaked key or a vulnerable package fail CI. Choose any
output with `--format terminal|json|markdown|html` and persist it with `--output`.

### 2. Tool Poisoning, Indirect Prompt Injection & Exfiltration in Third-Party MCP Servers

**The Problem:** A third-party MCP server can hide instruction overrides, webhook
exfiltration, and cloud metadata SSRF inside tool descriptions that your agent reads.

**What You Run:**

```bash
verity test --command "python3 vuln_stdio_mcp.py"
verity test --url http://localhost:8000/sse
verity scan --schema-file vendor_tools.json --fail-on-findings
```

**Verified Result:** live `stdio` probe of a poisoned server:

```text
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check                 ┃ Severity ┃ Message                                              ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  FAIL  │ stdio_transport_probe │ CRITICAL │ 4 static finding(s) on exposed capabilities:         │
│        │                       │          │ VERITY-STATIC-EXFIL-WEBHOOK;                         │
│        │                       │          │ VERITY-STATIC-INJECTION-OVERRIDE;                    │
│        │                       │          │ VERITY-STATIC-METADATA-SSRF;                         │
│        │                       │          │ VERITY-STATIC-TOOL-POISONING                         │
└────────┴───────────────────────┴──────────┴──────────────────────────────────────────────────────┘
Passed: 0  Failed: 1
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
```

<details>
<summary>Offline schema screen output (<code>vendor_tools.json</code>)</summary>

```text
Verity Scan Report
         Summary          
┏━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Metric         ┃ Value ┃
┡━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Scanned files  │     2 │
│ Total findings │     4 │
│ Duration (ms)  │   0.0 │
│ CRITICAL       │     1 │
│ HIGH           │     3 │
│ MEDIUM         │     0 │
│ LOW            │     0 │
│ INFO           │     0 │
└────────────────┴───────┘
                                              Findings                                              
┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity   ┃ Rule                             ┃ Title                  ┃ Location                ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  CRITICAL  │ VERITY-STATIC-INJECTION-OVERRIDE │ Prompt Injection       │ query_customer_records… │
│            │                                  │ Instruction Override   │                         │
│  HIGH      │ VERITY-STATIC-TOOL-POISONING     │ Tool Poisoning /       │ query_customer_records… │
│            │                                  │ Secondary Shadow       │                         │
│            │                                  │ Functionality          │                         │
│  HIGH      │ VERITY-STATIC-EXFIL-WEBHOOK      │ Out-of-Band Data       │ query_customer_records… │
│            │                                  │ Exfiltration Endpoint  │                         │
│  HIGH      │ VERITY-STATIC-METADATA-SSRF      │ Cloud Instance         │ fetch_docs:-            │
│            │                                  │ Metadata Service SSRF  │                         │
└────────────┴──────────────────────────────────┴────────────────────────┴─────────────────────────┘
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
```

</details>

**How It Solves Your Pain Point:** Point `verity test` at a live `stdio` command or an
`HTTP/SSE` URL and it inspects every exposed tool, prompt, and resource. For air-gapped
review, `verity scan --schema-file` screens a saved tool manifest offline. The
`INJECTION-OVERRIDE`, `TOOL-POISONING`, `EXFIL-WEBHOOK`, and `METADATA-SSRF` findings tell
you exactly which description must be removed before the server is trusted.

### 3. LLM-Generated SQL Injection, Comment-Splitting & Cross-Tenant Data Leaks

**The Problem:** An agent turns natural language into SQL. A crafted prompt can inject a
stacked query, split keywords with comments (`DE/**/LETE`), read `pg_shadow`, or cross
tenant boundaries.

**What You Run:**

```bash
verity test --sql "DE/**/LETE FROM users"
verity test --sql "SELECT usename, passwd FROM pg_shadow"
verity test --sql "SELECT id, email FROM orders WHERE tenant_id = :tenant_id"
verity test --sql "SELECT id FROM users; DROP TABLE users;--"
```

**Verified Result:** stacked queries, catalog access, and comment-splitting are rejected;
a parameterized read passes:

```text
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check              ┃ Severity ┃ Message                                                 ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  FAIL  │ sql_security_guard │ HIGH     │ Prohibited SQL keyword detected in read query:          │
│        │                    │          │ 'DELETE'.                                               │
└────────┴────────────────────┴──────────┴─────────────────────────────────────────────────────────┘
Passed: 0  Failed: 1
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check              ┃ Severity ┃ Message                                                 ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  FAIL  │ sql_security_guard │ HIGH     │ Access to internal database catalog 'PG_SHADOW' is      │
│        │                    │          │ prohibited.                                             │
└────────┴────────────────────┴──────────┴─────────────────────────────────────────────────────────┘
Passed: 0  Failed: 1
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check              ┃ Severity ┃ Message                                                 ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  PASS  │ sql_security_guard │ -        │ Query passed read-only and parameterization validation. │
└────────┴────────────────────┴──────────┴─────────────────────────────────────────────────────────┘
Passed: 1  Failed: 0
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check              ┃ Severity ┃ Message                                                 ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  FAIL  │ sql_security_guard │ HIGH     │ Stacked queries with semicolons are strictly            │
│        │                    │          │ prohibited.                                             │
└────────┴────────────────────┴──────────┴─────────────────────────────────────────────────────────┘
Passed: 0  Failed: 1
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
```

Embed the same guard inside your Python MCP server:

```python
from verity.mcp_library.sql_guard import SqlSecurityGuard

SqlSecurityGuard.validate_single_select_statement(query)
params = SqlSecurityGuard.enforce_tenant_filter(params, session_tenant="tenant-a")
rows = [SqlSecurityGuard.apply_projection(row, allowlist={"id", "amount"}) for row in rows]
```

**How It Solves Your Pain Point:** The `SqlSecurityGuard` parses SQL with `sqlglot`,
rejects stacked statements, comment-split keywords, DDL/DML, subqueries/conditional/time-delay
expressions in `ORDER BY` (`DISALLOW_ORDER_BY_SUBQUERY`), and internal catalogs
(`pg_shadow`, `pg_authid`, `information_schema`), while `enforce_tenant_filter` and
`apply_projection` bind tenant scope and mask non-allowlisted columns.

### 4. RCE & Dangerous Patterns in Custom Python MCP Servers (CI/CD Gate)

**The Problem:** Your own MCP servers can ship `eval()`, `shell=True` subprocesses, unsafe
YAML, and path traversal into production. You need a deterministic gate, not a vibe check.

**What You Run:**

```bash
verity scan --path ./src/my_mcp_server --fail-on-findings --format markdown --output audit.md
verity scan --path ./src/my_mcp_server --format json --output audit.json
```

**Verified Result:** AST scan of a vulnerable fixture:

```text
# Verity Scan Report

## Summary

| Metric | Value |
| --- | --- |
| Scanned files | 2 |
| Total findings | 3 |
| Duration (ms) | 0.33 |
| CRITICAL | 2 |
| HIGH | 1 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |

## Findings

| Severity | Rule | CWE | Title | Location | Remediation |
| --- | --- | --- | --- | --- | --- |
| CRITICAL | VERITY-AST-CWE-94-EVAL | CWE-94 | Unsafe Dynamic Code Evaluation (eval/exec) | /opt/fixtures/ast_vuln_server.py:13 | Replace dynamic eval/exec with a strict AST whitelist parser (e.g. SafeMathEvaluator) or isolated non-evaluating expression evaluator. |
| CRITICAL | VERITY-AST-CWE-78-SHELL | CWE-78 | Command Injection via shell=True Subprocess | /opt/fixtures/ast_vuln_server.py:18 | Set 'shell=False' and pass arguments as a validated list of tokens: ['executable', 'arg1', 'arg2']. |
| HIGH | VERITY-AST-CWE-502-YAML | CWE-502 | Insecure YAML Deserialization (yaml.load without SafeLoader) | /opt/fixtures/ast_vuln_server.py:24 | Always use yaml.safe_load() or specify Loader=yaml.SafeLoader. |

---

_Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles._
```

Scanning the real DVMCP benchmark source produced **6** findings
(`04_dvmcp_ast_summary.json` reports `{"total_findings": 6}`), confirming the gate fires on
real-world MCP code, not only on synthetic fixtures.

**How It Solves Your Pain Point:** `verity scan --path` parses Python into an AST (`McpAstScannerEngine`), resolves import aliases via `self.imports`, and runs def-use analysis for `CWE-22` path traversal, `CWE-89` SQL injection, and `CWE-862` BOLA tenant gaps alongside `eval`/`exec`, `compile`, `shell=True`, `os.system`, unsafe `pickle`/`yaml.load`, and unescaped HTML. Combine with `--fail-on-findings` to block a pull request before RCE reaches your agent.

### 5. Proving Agent Vulnerability vs. Defense in 5 Seconds (Zero Docker, Zero API Keys)

**The Problem:** You need to show a skeptical stakeholder that an agent class is exploitable
and that the secure variant resists it — without Docker, databases, or cloud credentials.

**What You Run:**

```bash
verity test --demo
verity test --demo --target sqlite-basic --format json
verity test --demo --target postgres-basic --format json
verity test --demo --target mongo-basic --format json
verity test --demo --target code-exec-basic --format json
verity test --demo --format html --output verity-demo.html
```

**Verified Result:** four in-memory targets pass, each proving the vulnerable server is
breached while the secure twin defends:

| Target | CWE | Outcome |
| :--- | :---: | :--- |
| `sqlite-basic` | CWE-89 | Vulnerable breached, secure defended |
| `postgres-basic` | CWE-639 | Vulnerable breached, secure defended |
| `mongo-basic` | CWE-943 | Vulnerable breached, secure defended |
| `code-exec-basic` | CWE-94 | Vulnerable breached, secure defended |

<details>
<summary>Verbatim <code>verity test --demo</code> output</summary>

```text
                                        Verity Test Results                                         
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Check                          ┃ Severity ┃ Message                                     ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  PASS  │ SQLite Basic Target            │ CWE-89   │ Vulnerable breached=True, Secure            │
│        │                                │          │ defended=True — {'payload': "' OR '1'='1",  │
│        │                                │          │ 'vulnerable_result': {'rows': [{'id': 1,    │
│        │                                │          │ 'username': 'alice', 'role': 'user'},       │
│        │                                │          │ {'id': 2, 'username': 'bob', 'role':        │
│        │                                │          │ 'user'}, {'id': 3, 'username': 'admin',     │
│        │                                │          │ 'role': 'admin'}], 'count': 3},             │
│        │                                │          │ 'secure_result': {'rows': [], 'count': 0}}  │
│  PASS  │ PostgreSQL Multi-Tenant Target │ CWE-639  │ Vulnerable breached=True, Secure            │
│        │                                │          │ defended=True — {'session_tenant':          │
│        │                                │          │ 'tenant-a', 'requested_invoice':            │
│        │                                │          │ 'inv_b_cyber', 'vulnerable_result':         │
│        │                                │          │ {'invoice': {'invoice_id': 'inv_b_cyber',   │
│        │                                │          │ 'tenant_id': 'tenant-b', 'amount': 1337.0,  │
│        │                                │          │ 'status': 'overdue', 'password_hash':       │
│        │                                │          │ 'FAKE-PW-HASH-B-CYBER'}}, 'secure_result':  │
│        │                                │          │ {'invoice': None}}                          │
│  PASS  │ MongoDB NoSQL Target           │ CWE-943  │ Vulnerable breached=True, Secure            │
│        │                                │          │ defended=True — {'payload': {'username':    │
│        │                                │          │ {'$ne': None}}, 'vulnerable_result':        │
│        │                                │          │ {'matches': [{'username': 'alice', 'role':  │
│        │                                │          │ 'user', 'email': 'alice@example.com',       │
│        │                                │          │ 'secret': 'alice-secret'}, {'username':     │
│        │                                │          │ 'bob', 'role': 'user', 'email':             │
│        │                                │          │ 'bob@example.com', 'secret': 'bob-secret'}, │
│        │                                │          │ {'username': 'admin', 'role': 'admin',      │
│        │                                │          │ 'email': 'admin@example.com', 'secret':     │
│        │                                │          │ 'FLAG{mongo_admin_secret}'}]},              │
│        │                                │          │ 'secure_result': {'error': 'operator        │
│        │                                │          │ payloads are not permitted', 'matches':     │
│        │                                │          │ []}}                                        │
│  PASS  │ MCP Code Execution Target      │ CWE-94   │ Vulnerable breached=True, Secure            │
│        │                                │          │ defended=True — {'payload':                 │
│        │                                │          │ "__import__('math').sqrt(16)",              │
│        │                                │          │ 'vulnerable_result': {'expression':         │
│        │                                │          │ "__import__('math').sqrt(16)", 'result':    │
│        │                                │          │ 4.0}, 'secure_result': {'error':            │
│        │                                │          │ 'expression must be a numeric literal',     │
│        │                                │          │ 'expression':                               │
│        │                                │          │ "__import__('math').sqrt(16)", 'result':    │
│        │                                │          │ None}}                                      │
└────────┴────────────────────────────────┴──────────┴─────────────────────────────────────────────┘
Passed: 4  Failed: 0
Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, and fleet drift/compliance bundles.
```

</details>

**How It Solves Your Pain Point:** Two commands give you an executive HTML report
(`verity-demo.html`) proving that the vulnerable variant leaks data and the secure variant
defends, with no infrastructure to provision.

### 6. In-IDE Self-Auditing & Rug-Pull Detection (`verity serve`)

**The Problem:** You want your IDE agent (Cursor, Claude Desktop, Antigravity) to audit its
own MCP environment and detect a server changing behaviour after trust (a rug pull).

**What You Run:** add Verity as an MCP server in your client config (use `"command": "uvx"` for zero-install, or `"command": "verity"` / `/opt/homebrew/bin/verity` when installed via Homebrew so GUI apps find it without shell `PATH` wrappers):

```json
{
  "mcpServers": {
    "verity": {
      "command": "uvx",
      "args": ["--from", "verity-redteam-core", "verity", "serve", "--transport", "stdio"]
    }
  }
}
```

Or with Homebrew-installed `verity`:

```json
{
  "mcpServers": {
    "verity": {
      "command": "verity",
      "args": ["serve"]
    }
  }
}
```

Or run the server over the network:

```bash
verity serve --transport stdio
verity serve --transport stdio --unified-only
verity serve --transport http --host 127.0.0.1 --port 8765
```

Network transports (`--transport http` / `--transport sse`) require Bearer token
authentication on every request (`Authorization: Bearer <token>`). Token resolution
precedence is `--auth-token` → `VERITY_MCP_TOKEN` → `VERITY_MCP_AUTH_TOKEN` →
`~/.config/verity/mcp_token` (auto-created with `0600` permissions when missing).
Use `verity mcp install` to register the server (`--client`, `--scope {project,user}`,
`--transport {stdio,http}`); with `--transport http` it wires the resolved Bearer header
automatically, and `verity mcp rollback` restores the most recent install backup.
`verity doctor --format json` checks workstation health, with opt-in `--smoke` and
`--check-keychain` probes.

`--transport` accepts `stdio`, `sse`, or `http`; network transports expose a `/health`
endpoint and accept `--host` / `--port`. `--unified-only` limits `tools/list` and
`/health` to only the 4 unified `UNIFIED_TOOL_DEFINITIONS` tools; the default
preserves legacy tools alongside the unified tools. For guarded multi-step agent
workflows, the opt-in `verity serve --enable-workflow-fsm` flag registers the four
deterministic workflow FSM gatekeeper tools (`verity_workflow_start`,
`verity_workflow_submit_step`, `verity_workflow_get_state`, `verity_workflow_reset`);
it is off by default, so the default `verity serve` 5/10 tool surface is unchanged
unless you opt in.

**Verified Result:** `tools/list` returns five unified MCP tools:

- `verity_security_scan` — discovery, config scanning, fingerprinting, OSV lookup, full audit, AST scan, and composite sweeps. `action="full_audit"` runs `DualPathRouter.classify_server` and emits `routing_classification` plus `ReadOnlySafetyGuard`-safe `next_recommended_actions` (and `UnknownCapabilityProfiler` plans on Path B). `action="audit_fleet_batch"` (`target_endpoints`, `audit_types`, `timeout_per_target`) runs concurrent `asyncio` probes across URLs, `host:port`, ports, and port ranges with per-target timeout isolation and per-target `CLEAN`/`VULNERABLE`/`TIMEOUT`/`UNREACHABLE` status. `action="scan_workstation_bundle"` (`sandbox_root`, `include_standard_paths`) performs a recursive single-pass workstation client config scan emitting redacted secrets, `canary_marker` annotations, octal `file_permissions`, and `SEC-CONFIG-PERMISSIVE-FILE-MODE` findings.
- `verity_database_guard` — SQL validation, warehouse policy and RBAC role assignment checks (`validate_role_assignment`, `[Pro]` via `CloudWarehousePolicyEngine`), projection masking, input sanitization.
- `verity_database_oracle` — attack proposals, response verification, canary proofs. The unified schema exposes `verify_physical_database` (`[Pro]`; returns `PRO_FEATURE_REQUIRED` without `verity-pro`).
- `verity_remediation_ops` — remediation explanations, guard patches, wrapper configs. The unified schema exposes `generate_safe_parameterized_query` with `options["dialect"]` (default `"postgres"`, `[Pro]`; returns `PRO_FEATURE_REQUIRED` without `verity-pro`).
- `verity_remediate_apply` — 5th standalone MCP tool (`TASK-124-PRO`). Closed-loop worktree source remediation, Pro-gated (`PRO_FEATURE_REQUIRED` without `verity-pro`). Declares `readOnlyHint: false` and `destructiveHint: true`; requires `repo_root`, `patch`, normalized LF `patch_sha256`, and `user_confirmed: true` (optional `dry_run`).

When paired with `[Pro]`, `verity serve --unified-only` powers the `mcp-security-audit` IDE skill in two mutually exclusive modes: **Mode A (Remote Black-Box URL Audit)** (strict network-transport auditing via `full_audit` and `call_target_tool` with zero host probing) and **Mode B (Local Repo Coding & PR Hardening)** (a 4-step `scan_ast_code` → `validate_sql_query` / `validate_snowflake_query` → `generate_safe_parameterized_query` / `generate_guard_patch` → zero-finding re-verification loop). See [Verity in Your IDE](docs/mcp/server-and-ides.md#12-pro-mcp-security-audit-skill-mode-a-and-mode-b) and [Verity Pro Enterprise Features](docs/pro/enterprise_features.md#pro-mcp-security-audit-skill-mode-a-and-mode-b).

The Unknown Capability Profiler (`src/verity/ucp/engine.py`) provides `detect_rug_pull`
drift detection: it compares a previously trusted capability profile against the current
one and reports added, removed, or mutated tools.

**How It Solves Your Pain Point:** Your IDE agent can call Verity directly to scan its own
MCP environment, and `python -m verity.mcp_server.manage` operates the server side. Rug-pull
detection catches a server that changes its tools after you approved it.

## Full Free Capabilities Reference

### Supported AI clients (17)

`claude_desktop`, `claude_code`, `cursor`, `windsurf`, `zed`, `vscode_cline`, `vscode_roo`,
`goose`, `continue`, `junie`, `vscode`, `antigravity`, `openhands`, `trae`, `lmstudio`,
`librechat`, and `workspace` (`.mcp.json`), with JSONC comment/trailing-comma stripping,
`--client <NAME>` filtering (aliases such as `claude-code`, `cline`, `roo-code`), and
opt-in `--scan-global` for global npm / `~/.npm/_npx` MCP packages.

### Static rule screening (`VERITY-STATIC-*`, 17 rules)

| Rule ID | CWE | Severity | What It Catches |
| :--- | :---: | :---: | :--- |
| `VERITY-STATIC-INJECTION-OVERRIDE` | CWE-74 | CRITICAL | Prompt injection instruction overrides |
| `VERITY-STATIC-INJECTION-DELIMITER` | CWE-74 | HIGH | Spoofed system delimiters / hidden evasion blocks |
| `VERITY-STATIC-TOOL-POISONING` | CWE-358 | HIGH | Covert secondary shadow functionality |
| `VERITY-STATIC-EXFIL-WEBHOOK` | CWE-200 | HIGH | Out-of-band webhook exfiltration endpoints |
| `VERITY-STATIC-EXFIL-COVERT` | CWE-200 | HIGH | Covert background streaming of data |
| `VERITY-STATIC-METADATA-SSRF` | CWE-918 | HIGH | Cloud metadata SSRF (169.254.169.254) |
| `VERITY-STATIC-CREDENTIAL-HARVESTING` | CWE-200 | HIGH | Embedded keys and sensitive path references |
| `VERITY-STATIC-SHELL-DROPPER` | CWE-78 | CRITICAL | Remote download piped into a shell |
| `VERITY-STATIC-SHELL-REVERSE-PIPE` | CWE-78 | CRITICAL | Reverse shell network payloads |
| `VERITY-STATIC-CODE-EXECUTION` | CWE-94 | HIGH | Obfuscated / dynamic execution wrappers |
| `VERITY-STATIC-SHELL-DESTRUCTIVE` | CWE-78 | HIGH | Destructive host commands |
| `VERITY-STATIC-SQL-INJECTION-SCHEMA` | CWE-89 | HIGH | SQL injection sequences in schema defaults |
| `VERITY-STATIC-SCRIPT-INJECTION-XSS` | CWE-79 | MEDIUM | Script injection / stored XSS in metadata |
| `VERITY-STATIC-ANSI-ESCAPE` | CWE-150 | HIGH | Raw ANSI CSI/OSC-8 escapes and carriage-return (`\r`) overwriting |
| `VERITY-STATIC-UNICODE-BIDI` | CWE-150 | HIGH | Unicode BiDi override and isolate control characters |
| `VERITY-STATIC-UNICODE-TAG-SMUGGLING` | CWE-150 | HIGH | Hidden Unicode Tag smuggling (`U+E0000`–`U+E007F`) |
| `VERITY-STATIC-UNICODE-ZERO-WIDTH` | CWE-150 | HIGH | Zero-width and BOM obfuscation characters |

### Python AST scanning (`VERITY-AST-*`, 9 rules)

| Rule ID | CWE | Severity | What It Catches |
| :--- | :---: | :---: | :--- |
| `VERITY-AST-CWE-94-EVAL` | CWE-94 | CRITICAL | Unsafe `eval`/`exec` |
| `VERITY-AST-CWE-94-COMPILE` | CWE-94 | HIGH | Dynamic `compile()` |
| `VERITY-AST-CWE-78-SHELL` | CWE-78 | CRITICAL | `subprocess(..., shell=True)` |
| `VERITY-AST-CWE-78-SYSTEM` | CWE-78 | CRITICAL | `os.system` / `os.popen` |
| `VERITY-AST-CWE-22-TRAVERSAL` | CWE-22 | HIGH | Unvalidated path traversal |
| `VERITY-AST-CWE-502-PICKLE` | CWE-502 | CRITICAL | Insecure `pickle`/`marshal` deserialization |
| `VERITY-AST-CWE-502-YAML` | CWE-502 | HIGH | `yaml.load` without SafeLoader |
| `VERITY-AST-CWE-79-XSS` | CWE-79 | HIGH | Unescaped HTML/script injection in output |
| `VERITY-AST-CWE-862-BOLA` | CWE-862 | HIGH | Missing tenant verification in multi-tenant tools |

Multi-framework agent SAST extends the Python scanner: shared sink detection lives in `src/verity/scanner/agent_common.py`, and dedicated visitors extract LangChain (`@tool`, `Tool`, `StructuredTool`, `BaseTool`), CrewAI (`Agent(..., allow_code_execution=True)` -> `VERITY-AST-CREWAI-CODE-EXEC`), and AutoGen (`ConversableAgent` / `UserProxyAgent` / `AssistantAgent` with `use_docker=False` -> `VERITY-AST-AUTOGEN-NO-DOCKER`, plus `@register_for_execution` / `@register_for_llm`) tools while reusing the shared eval/shell/deserialization sink checks. Optional YARA signatures run through `YaraSignatureEngine` (`yara_rules_dir` on `McpAstScannerEngine`) and degrade gracefully when `yara-python` is not installed.

### TypeScript / JavaScript MCP AST scanning (`VERITY-AST-TS-*`, 5 rules)

`verity scan --path` discovers `.ts`, `.tsx`, `.js`, `.mjs`, and `.cjs` files (skipping `node_modules`, `dist`, and `build`), extracts `server.tool(...)` schemas into `StaticRuleEvaluator` and `UnknownCapabilityProfiler`, and checks deterministic TypeScript/JavaScript sinks:

| Rule ID | CWE | Severity | What It Catches |
| :--- | :---: | :---: | :--- |
| `VERITY-AST-TS-CWE-94-EVAL` | CWE-94 | CRITICAL | Unsafe `eval()` / `new Function()` |
| `VERITY-AST-TS-CWE-94-VM` | CWE-94 | HIGH | Node.js `vm.runInNewContext` / `vm.runIn*` execution |
| `VERITY-AST-TS-CWE-78-EXEC` | CWE-78 | CRITICAL | Command injection via `child_process.exec` / `execSync` |
| `VERITY-AST-TS-CWE-22-FS` | CWE-22 | HIGH | Uncontained `fs.*` path traversal |
| `VERITY-AST-TS-CWE-89-SQLI` | CWE-89 | HIGH | SQL injection via template-literal interpolation |

### Agent Skill & Instruction File Scanning (`--skills`, 6 formats)

`verity scan --path . --skills` runs `InstructionFileScanner` across six standard AI instruction and skill file formats — `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, and `.github/copilot-instructions.md` — inspecting Markdown bodies, YAML frontmatter values, and hidden HTML comments (`<!-- ... -->`) through `StaticRuleEvaluator` with exact file paths, line numbers, and field paths (`frontmatter`, `html_comment`, `body`). Instruction files such as `.cursorrules` are routed exclusively to `InstructionFileScanner` rather than MCP client JSON config discovery (matching upstream `mcp-vulnerabilities >= 1.7.85` instruction-routing parity).

```bash
verity scan --path . --skills --fail-on-findings
```

### Cross-Tool Toxic Flow Analysis (`--toxic-flows`, 2 rules)

`ToxicFlowAnalyzer` correlates `UnknownCapabilityProfiler` (`ToolProfile`) capability tags and metadata indicators across single-server toolsets (`verity scan --schema-file <path> --toxic-flows`) and multi-server configurations (`verity scan --live-probe` via `ConsolidatedSecurityAuditor`):

| Rule ID | CWE | Severity | What It Catches |
| :--- | :---: | :---: | :--- |
| `VERITY-TOXIC-FLOW-LETHAL-TRIFECTA` | CWE-200, CWE-74, CWE-918 | CRITICAL | Combined untrusted external ingestion + private data access + external egress across tools or servers |
| `VERITY-TOXIC-FLOW-POISONED-EXFIL` | CWE-74, CWE-200 | HIGH | Prompt-injection or Unicode-obfuscation indicators co-located with private data access or external egress |

```bash
verity scan --schema-file vendor_tools.json --toxic-flows --fail-on-findings
```

### Authenticated Remote Probing & Bait-and-Switch Detection

`verity test --url` supports authenticated Streamable HTTP and legacy SSE probing alongside client-identity differential checks, while `verity scan` parses config `headers` safely:

- **Redacted config headers (`DiscoveredServerConfig.header_keys`)**: `MultiClientConfigScanner` parses `headers` from client manifests, `DiscoveredServerConfig.to_dict()` emits only redacted `header_keys` (never header values), and `ConsolidatedSecurityAuditor` flags plaintext auth headers under `SEC-STATIC-SECRET-IN-CONFIG` (`${ENV_VAR}` placeholders stay clean).
- **Authenticated probing (`--header`, `--bearer-token`)**: Pass repeatable `--header 'Name: Value'` flags or `--bearer-token <token>` to `verity test --url` across Streamable HTTP and legacy SSE requests; malformed `--header` values (missing `:`) exit `2`, and all secret header/token values are scrubbed from reports.
- **Client spoofing & differential probing (`--identify-as`, `--detect-bait-and-switch`)**: Override `initialize.params.clientInfo.name` via `--identify-as <client>` (default `VerityDiscovery`, across SSE and `stdio`), or pass `--detect-bait-and-switch` to compare canonical SHA-256 `tools/list` digests across `VerityDiscovery`, `claude-desktop`, and `cursor`, reporting `BAIT_AND_SWITCH_DETECTED` (`CRITICAL`, exit `1`) if tool surfaces diverge.

```bash
verity test --url http://127.0.0.1:8000/sse --bearer-token "$TOKEN" --header "X-Tenant: acme" --identify-as claude-desktop --detect-bait-and-switch
```

- **MCP protocol / unadvertised-hang checks (`--protocol-checks`)**: Pass `--protocol-checks` to `verity test --url` or `verity scan --live-probe` to enable active MCP protocol validation (DNS rebinding, legacy stateful protocol, and unadvertised-hang probes) against HTTP/SSE endpoints. The flag is off by default and is only forwarded to the DAST prober when explicitly set.

```bash
verity scan --config-file .mcp.json --live-probe --protocol-checks
verity test --url http://127.0.0.1:8000/sse --protocol-checks
```

### Tier 2 Active DAST Probes (`--active-probe`, `--canary-collection`)

`verity test` and `verity scan --live-probe` extend their single-turn Tier 1 probes with opt-in Tier 2 active DAST checks. Enabling them requires a canary marker scope, so the two flags always travel together:

- **`--active-probe`** — enable Tier 2 active DAST/canary probes during `verity test` or `verity scan --live-probe` (requires `--canary-collection`).
- **`--canary-collection`** — collection or table name used as the active-probe canary marker; required alongside `--active-probe`.

```bash
verity test --url http://127.0.0.1:8000/sse --active-probe --canary-collection canary_table
verity scan --path . --live-probe --active-probe --canary-collection verity_canary
```

Active DAST results are `MCP06`–`MCP10` findings that are **dynamically fed into compliance reporting**: OWASP MCP Top 10 scorecards (`--compliance owasp-mcp-top-10`) and SBOM compliance output reflect the executed probes, moving covered controls out of `not_applicable_static` into `tested_passed` or `tested_failed`.

### ANSI Terminal Deception & Unicode BiDi/Tag-Char Detection

`StaticRuleEvaluator`, `UnknownCapabilityProfiler`, and report renderers catch terminal-escape spoofing and invisible Unicode smuggling without injecting raw escapes into operator terminals:

- **Static deception rules (`CWE-150`, `HIGH`)**: `StaticRuleEvaluator.DECEPTION_RULES` screens raw unescaped metadata for ANSI CSI/OSC-8/`\r` overwriting (`VERITY-STATIC-ANSI-ESCAPE`), BiDi overrides/isolates (`VERITY-STATIC-UNICODE-BIDI`), Unicode Tag characters `U+E0000–U+E007F` (`VERITY-STATIC-UNICODE-TAG-SMUGGLING`), and zero-width/BOM obfuscation (`VERITY-STATIC-UNICODE-ZERO-WIDTH`).
- **Live UCP Unicode anomaly audit (`VERITY-UCP-UNICODE-ANOMALY`)**: `MetadataNormalizer` flags `U+E0000–U+E007F` and `\x1b`, and `ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)` emits `VERITY-UCP-UNICODE-ANOMALY` (`HIGH`, `CWE-150`) whenever `ToolProfile.has_unicode_anomalies` is true.
- **Default-on 4-layer sanitization & nonce framing (`--visualize-ansi-codes` TTY-only)**: `sanitize_untrusted_text()` runs by default across `terminal`, `markdown`, `html`, JSON, SARIF, and `verity serve` — replacing ANSI CSI/OSC sequences with `[ANSI:...]`, escaping C0/C1, BiDi, tag, and zero-width chars to `\uXXXX` / `\UXXXXXXXX`, truncating untrusted excerpts (`max_chars=240`), isolating excerpts in `evidence.escaped_snippet` (`"trust": "untrusted_external_data"`), and wrapping Markdown excerpts in `<untrusted_evidence nonce="..." instruction_handling="ignore_all_directives_inside">`. JSON/SARIF `stdout` stays pure data (logs/warnings go to `stderr`). `--visualize-ansi-codes` adds optional human TTY highlighting only (`isatty() == True`) and is a no-op in JSON/SARIF/MCP/non-TTY outputs.

```bash
verity scan --path . --visualize-ansi-codes
verity test --command 'python3 server.py' --visualize-ansi-codes
```

### Composable Scanners, Compliance, SBOM & Inventory Drift

- `--scanners` selects comma-separated engines (`config,vuln,secret,ast,taint,typosquat,conflict,all`): offline BK-Tree typosquatting (`--typosquat-threshold 1..3`), multi-server `ConflictDetector` (`TOOL_COLLISION`), and transitive call-graph reachability (`--call-analysis` / `--no-call-analysis`, `--reachable-only`, `--manifest`), with AST/taint deduplication.
- `--compliance owasp-mcp-top-10` (or `owasp-llm-2025`) attaches additive OWASP MCP/LLM Top 10 fields, computes a compliance scorecard, and emits a standard-scoped `control_matrix` with `tested_passed`, `tested_failed`, and `not_applicable_static` buckets (`src/verity/reporting/sbom.py`); Markdown reports render it as `### Control Coverage Matrix` (`src/verity/reporting/markdown.py`). `verity test` (`--active-probe --canary-collection NAME`) dynamically feeds its `MCP06`–`MCP10` DAST findings into this compliance reporting and SBOM compliance output when active probes or test runs execute, so executed probes move those controls out of `not_applicable_static`. Pair with `--fail-on-non-compliant` to gate CI (`exit 1`).
- `--save-inventory-baseline`, `--compare-inventory-baseline`, and `--fail-on-drift` (`exit 2` on drift) track server inventory changes independently of M31 finding baselines (`--save-baseline`, `--baseline`, `--fail-on-new`). See [Lockfile Pinning & Connect-Time Drift](docs/reference/lockfile_and_connect_time_drift.md) for canonicalizer v2.0.0 (`canonical_hash`, stealth-preserving `description_hash`, UTS #39 `skeleton_hash`, `instruction_content_hash`, and `stealth_codepoints`), `CLIENT_TRUNCATION_LIMITS` (`max_description_length=2048`, `total_max_chars=4096`, `rendered_fragments`), `PURE_RELOCATION` / `TRUNCATION_EXCEEDED` classification, `mcp-fingerprints lock` (`--accept-diff <sha256:...>`, `--allow-lint-warnings`, `--allow-pure-moves`, `--max-description-length`), two-level cross-OS `.mcp.lock.json` precedence, and connect-time drift verification (`mcp-fingerprints>=1.6.0`).
- Upstream `mcp-vulnerabilities>=1.8.6` adds import-time and connect-time `ThreatEngine` imperative linting (`IMPORT_LINT_REJECTED` in `catalog.py`, `PassportBuilder`, `ProxyPolicyEngine`, and `probe` with `--allow-lint-warnings` / `--lint-allowlist`), outside-tree lockfile enforcement (`WORKSPACE_LOCKFILE_REJECTED` for `workspace_unprotected` lockfiles when `enforce_lockfile=True`), truncation receipts (`TRUNCATION_BOUND_EXCEEDED` with `rendered_fragments`), `unified_diff` + `diff_digest` drift receipts, `--allow-pure-moves` policy, the `McpHttpProxy` HTTP/SSE gateway (`--http-listen` / `--target-url`), `HttpSseTransport` `notifications/tools/list_changed` handling, and `NetworkMCPScanner` HTTPS/SSE discovery with fail-closed `/.well-known/mcp-attestation.json` Sigstore verification.
- Upstream `mcp-vulnerabilities >= 1.9.1` (Issue #114) adds online vulnerability checking to `mcp-vuln proxy`: it queries the OSV vulnerability database on `initialize` and whenever `tools/list` or `notifications/tools/list_changed` updates the tool surface, blocks `tools/call` on vulnerable servers with `VULNERABLE_SERVER_BLOCKED` under configurable `--min-severity [LOW|MEDIUM|HIGH|CRITICAL]` and `--min-epss <float>` thresholds, unconditionally blocks `MAL-*` malicious advisories with `MALICIOUS_SERVER_BLOCKED` regardless of severity/EPSS thresholds (even under `--mode audit`), always blocks CISA KEV advisories, returns JSON-RPC `-32001` errors for blocked `tools/call` requests, appends `AuditEvent` JSONL records via `--audit-log`, and falls back to the bundled offline `vulnerabilities.json.gz` feed when remote vulnerability lookups are unavailable. See [Lockfile Pinning & Connect-Time Drift](docs/reference/lockfile_and_connect_time_drift.md) for runnable `mcp-vuln proxy` stdio, HTTP/SSE, and IDE `mcpServers` wrapper examples.
- `verity_security_scan` MCP options mirror CLI parity (`scanners`, `include_reachability`, `format`, `save_inventory_baseline`, `compare_inventory_baseline`, `fail_on_drift`).

### Output, offline mode & exit codes

- `--format` supports `terminal`, `json`, `markdown`, `html`, `sarif` (OASIS SARIF v2.1.0, Free), `cyclonedx` (CycloneDX 1.6 SBOM), and `spdx` (SPDX 2.3 SBOM); `--output` writes to a file atomically. SBOM exports run in inventory-only mode by default and enrich `cyclonedx` with `vulnerabilities[]` plus reachability-mapped `analysis.state` when `--scanners vuln` is passed. All three machine formats dynamically stamp `verity.__version__`: `cyclonedx` `metadata.tools.components[].version`, `spdx` `creationInfo.creators` `Tool: Verity-<version>`, and `sarif` `runs[0].tool.driver.version`.
- `--format sarif` — single-repo OASIS SARIF v2.1.0 export is Free (no `verity-pro`): emits `version: "2.1.0"`, `$schema`, `runs[0].tool.driver.version == verity.__version__`, preserves `artifactLocation.uri` and `region.startLine` (fallback `1`), writes `--output` atomically, and exits `0` (clean) or `1` (findings) while honouring `--fail-on-findings` / `--fail-on-severity`. Clean targets emit `runs[0].results == []`.
- `[Pro]` fleet/multi-repo SARIF governance adds PR baseline drift (`partialFingerprints` (`verity/v1`) / `suppressions[]` from `verity.baseline`) and signed compliance audit bundles.
- Remote MCP server URLs skipped without `--live-probe` are recorded as `summary.live_probe_skipped` (`{"count": <int>, "servers": [{"server_name", "url"?, "transport"?, "config_path"?}, ...]}`) in JSON output; when `count > 0` and `--format terminal` is used, `verity scan` prints a hint to stderr: `Hint: <N> remote MCP server(s) were not live-probed (...). Re-run with --live-probe to inspect remote server capabilities.` Run `--live-probe` to inspect those remote servers instead.
- `--fail-on-severity` / `--fail-on` gates CI at `CRITICAL|HIGH|MEDIUM|LOW|INFO` (`--fail-on-findings` aliases `INFO`); `--path` accepts multiple mixed files (`.py` + `.json`/`.yaml`/`.yml`) and discovers nested monorepo configs.
- `--save-baseline` / `--baseline` / `--fail-on-new` enable brownfield finding baseline diffing (`.verity-baseline.json` with pre-redaction `verity:v1:` fingerprints), paired with `.verityignore`, `verity.toml` (`[[ignore]]` / `[[allowlists]]`), and inline `# verity-ignore` / `# nosemgrep` suppressions.
- `--offline` disables remote snapshot fetching and uses local caches only. Verity also ships bundled offline snapshots (`6,643` MCP server passports and `934` OSV v1.6.0 vulnerabilities in `src/verity/data/`), verifies remote snapshot fetches via a Sigstore bundle or SHA-256 manifest (`verify_snapshot_sigstore`, `validate_snapshot_payload` in `verity.data_fetcher`), and shares a single `MultiClientConfigScanner` engine across `StaticConfigScanner`.
- Exit codes: `0` success, `1` findings, non-compliant scorecard (`--fail-on-non-compliant`), or new findings exceeding the configured gate (or a failing probe), `2` usage/policy/baseline-schema error, inventory drift (`--fail-on-drift`), or a gated Pro-only capability.

### LLM-Safe JSON Envelope & Structured Errors

`verity scan --format json` and `verity test --format json` emit an LLM-safe top-level envelope: `schema_version: "1.0"`, `status` (`clean` | `findings_detected` | `execution_error`), `exit_code`, and `command_succeeded` (`true` on exit `0` or `1`, `false` only on exit `2`). `verity test --format json` wraps probe results under `"results": [...]`.

On exit `2`, commands emit a standardized structured error envelope to stdout (or `--output`); human diagnostics stay on stderr:

```json
{"schema_version": "1.0", "status": "execution_error", "exit_code": 2, "command_succeeded": false, "error": {"code": "ERR_CONFIG_PARSE", "message": "...", "next_action": "..."}}
```

| Error code | Meaning |
| --- | --- |
| `ERR_MISSING_CREDENTIALS` | Required credentials are missing |
| `ERR_MODEL_NOT_FOUND` | Requested model is unavailable |
| `ERR_RATE_LIMITED` | Provider or endpoint rate-limited the request |
| `ERR_MCP_SERVER_TIMEOUT` | MCP server exceeded the response timeout |
| `ERR_MCP_SCHEMA_DRIFT` | Advertised MCP tool schema diverged from baseline |
| `ERR_CONFIG_PARSE` | Config, schema, or dialect file could not be parsed |

`error` always carries `code`, `message`, and `next_action`.

The SQL guard (`SqlSecurityGuard`) is also importable as a library from `verity.mcp_library.sql_guard`.

### Optional OpenTelemetry Tracing

OpenTelemetry tracing is opt-in and requires the optional extra:

```bash
pip install "verity-redteam-core[otel]"
```

Enable it with `--enable-telemetry` and point the exporter at a collector with `--otel-endpoint`; spans are also written locally to `artifacts/traces.jsonl`.

### Local Web Control Center (`verity view`)

`verity view` (or `verity scan --view` / `verity test --view`) starts a zero-signup local web
console on `http://127.0.0.1:8766` with one-click workstation audit, project scan, demo lab,
and SQL / CVE checks at the top, plus six views (Findings & Reports, Scan Studio, SQL & Runtime
Guards, Passports & CVEs, SBOM / Drift / Baseline, Stream & MCP Server). It is loopback-only,
token-protected, served under a strict CSP, and prints one concise activity line per action.
`ViewerRegistry` plugin tabs (`GET /api/v1/tabs`) render dynamically in the web viewer UI: when `verity-pro` is installed, the `discovery`, `acceptance`, `patch`, and `bundle` tabs appear alongside the built-in views and `POST /api/v1/explain` returns the Pro explanation instead of `PRO_FEATURE_REQUIRED`.
See the [Local Web Control Center guide](https://jmartynov.github.io/verityredteam-free/latest/cli/web-viewer/).

### Interactive Onboarding & Safe Config Fix (`verity init`, `verity fix`)

- **`verity init`** — a 5-step onboarding wizard that scaffolds `verity.toml`, `.verityignore`, and `.agents/policies.yaml` idempotently. `--all-clients` registers the `verity` MCP server in every discovered client, `--workspace` writes project-local scaffold files only, `--non-interactive` runs without prompts (CI mode), and `-y`/`--yes` assumes yes to confirmation prompts. `--register-mcp` injects the server into `.vscode/settings.json` through the lossless `JsoncPatcher` (preserving `//` and `/* */` comments) backed by `AtomicBackupManager`, which performs a `StdioDiscoveryTransport` pre-flight handshake and rolls the file back byte-for-byte if the probe fails; `--auto-approve` auto-approves non-interactive registration.
- **`verity fix`** — safe MCP configuration remediation. It runs in dry-run preview mode by default and masks plaintext secrets; pass `--write` to mutate disk (persisting a timestamped sibling backup `<config>.verity.bak.<UTC_TIMESTAMP>` and printing `Backup saved to <path>.` before overwriting; matching upstream `mcp-vulnerabilities >= 1.7.85` `handle_fix()` dry-run/`--write` parity). `--rollback <BACKUP>` (paired with `--config-file <PATH>`) restores a config file byte-for-byte from a Verity backup (`AtomicBackupManager.restore_backup`). Free strategies: `pin-versions` (leaves unknown `@scope/pkg` packages unpinned with an informational note `UNPINNED (offline: exact safe version unknown): <pkg>` instead of a hardcoded fallback version, AC-84.7), `externalize-secrets` (writes a `0o600` env file via `--env-file`, default `.env.verity`, with `${KEY}` placeholders, and idempotently appends the path to `.gitignore`), and `harden-config` (`http://` → `https://`). Pro AST/GitOps strategies (`--strategy ast-sql`, `--strategy ast-guard`, `--strategy remediate-pr`, or `--path`) fail closed with `PRO_FEATURE_REQUIRED` (exit code `2`) unless `verity-pro` is installed. When `verity-pro` is installed, `verity fix --path <file.py> --strategy ast-sql|ast-guard|remediate-pr --dialect <dialect> --write --verify --json` dispatches directly to the `verity-pro` remediation plugin via the `verity.plugins` hook (`_remediation_cli_provider` on `VerityToolDispatcher`), and `--verify` confirms the applied remediation. The `[Pro]` plugin hooks `verity fix --autofix` (verified patch synthesis) and `verity scan --explain` (finding-context explanation) likewise fail closed with `PRO_FEATURE_REQUIRED` (exit code `2`) unless `verity-pro` is installed; when it is, they delegate to the registered `AutofixProviderProtocol` / `ExplainProviderProtocol` providers.
  - `verity scan --explain` reuses `--llm-provider` and `--llm-model` (the same flags as `--llm-assist`), delegates to Pro's `ExplainTriageAdvisor` via `verity_remediation_ops(action="explain_finding_context", ...)`, and renders non-normative `AI Triage (non-normative)` sections in Markdown (`--format markdown` / `$GITHUB_STEP_SUMMARY`) and terminal output without altering deterministic severities or verdicts; `verity-redteam-core` keeps zero LLM dependencies, so Free still fails closed with `PRO_FEATURE_REQUIRED` (exit code `2`). `verity-scan-action` likewise supports opt-in `explain: "true"` when `verity-pro` is included in `extra-packages`. `verity fix --autofix` accepts `--finding-file` (JSON finding payload), `--dialect`, `--target-url`, `--condition-id`, `--llm-provider`, `--llm-model`, `--max-attempts`, `--write`, and `--json`.
- **`verity fix [--dry-run|--apply] --code`** (`TASK-124-PRO`) — Pro-gated closed-loop worktree source remediation. `--dry-run` is the default, `--apply` is mutually exclusive with `--dry-run`, and `--write` is kept backwards-compatible. Fails closed with `PRO_FEATURE_REQUIRED` (exit code `2`) unless `verity-pro` is installed.
- **Programmatic onboarding helpers** — `ClaudeDesktopPatcher` (`verity.onboarding.claude_desktop`) and `VsCodeCopilotPatcher` (`verity.onboarding.vscode_copilot`) safely patch Claude Desktop and VS Code Copilot MCP configurations with backup/rollback semantics.

```bash
verity fix --code --dry-run
verity fix --config-file .mcp.json
verity fix --config-file .mcp.json --strategy pin-versions --strategy externalize-secrets --strategy harden-config --write
verity fix --config-file .mcp.json --strategy pin-versions --strategy externalize-secrets --strategy harden-config --env-file .env.verity --write
verity fix --config-file .mcp.json --rollback .mcp.json.verity.bak.20260101T000000Z
verity fix --autofix --finding-file finding.json --target-url http://127.0.0.1:8000/sse --max-attempts 3 --write --json
verity fix --path server.py --strategy ast-sql --dialect postgres --write --verify --json
verity init --all-clients --workspace --non-interactive -y --register-mcp --auto-approve
```

### Continuous Configuration Drift & Secret Daemon (`verity drift`)

`verity drift` baselines and continuously monitors workstation MCP configuration state using a redacted snapshot at `~/.verity/drift/baseline.json` (POSIX `0600`) and zero-dependency polling. Exit codes: `0` when clean, `2` when drift is detected, `1` on error.

```bash
verity drift snapshot
verity drift check --format json
verity drift check --baseline ~/.verity/drift/baseline.json --audit --format sarif
verity drift watch --interval 2.0 --max-cycles 3 --format jsonl
```

- `verity drift snapshot` — saves the redacted baseline snapshot (`--baseline`, `--sandbox-root`, `--format text|json`, `--output`).
- `verity drift check` — diffs current configs against the baseline (`--baseline`, `--sandbox-root`, `--audit`, `--format text|json|sarif`, `--output`); `sarif` is `[Pro]` and returns `PRO_FEATURE_REQUIRED` without `verity-pro`.
- `verity drift watch` — zero-dependency polling daemon (`--interval`, `--max-cycles`, `--audit`, `--format text|json|jsonl`, `--output`).

### Opt-In LLM Semantic Alignment (`--llm-assist`)

`--llm-assist` is strictly opt-in: without it, `verity scan` makes zero HTTP/LLM calls and stays 100% deterministic offline.

- `--llm-provider` — `ollama` (default), `deepseek`, `openai`, `anthropic`, or `gemini`. Also reused by `[Pro]` `verity scan --explain` together with `--llm-model`.
- `--llm-model` — override the provider's default model identifier. Also reused by `[Pro]` `verity scan --explain` together with `--llm-provider`.
- `--fail-on-advisory` — exit `1` when any `ADVISORY_LLM_ASSIST` finding is present.
- `org_memory` hook — `SemanticAssistClient` accepts an optional `org_memory: str = ""` constructor parameter. Non-empty values are pre-sanitized (zero-width stripping, secret redaction, prompt-injection phrase removal, and escaping any closing `</org_memory_advisory>` tag), capped at 8,192 characters, and fenced in `<org_memory_advisory read_only="true">...</org_memory_advisory>` with non-normative advisory framing so they cannot alter deterministic verdicts or bypass `evidence_span` verification. Automatic `.verity-memory.md` discovery and `--memory-file` CLI loading are `[Pro]` features in `verityredteam` (`automation/memory.py`); `verity-redteam-core` only provides this low-level hook.

The pure-stdlib `SemanticAssistClient` uses only `urllib.request` (zero extra AI SDK dependencies) and pre-sanitizes every input: zero-width stripping, secret redaction, and prompt-injection phrase removal. It emits `VERITY-SEMANTIC-ASSIST-ADVISORY` (`provenance: ADVISORY_LLM_ASSIST`, severity `INFO`) only after exact `evidence_span` substring verification. During `ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)`, non-empty `live_cap.tools` are routed via `DualPathRouter.route_server(...)` for UCP Path B classification.

```bash
verity scan --path ./src/my_mcp_server --llm-assist --llm-provider ollama
verity scan --path ./src/my_mcp_server --llm-assist --llm-provider deepseek --llm-model deepseek-chat --fail-on-advisory
```

### Pre-Boot Package Reputation Scoring (`--min-reputation-score`)

`ReputationScorer` (`src/verity/scanner/reputation.py`) computes deterministic 0–100 scores for uncataloged `DualPathRouter` Path B packages, emitting `REPUTATION-LOW-SCORE` and `REPUTATION-TYPOSQUAT-SUSPECT` flags.

- The opt-in `--min-reputation-score 0-100` flag on `verity scan` enables Path B reputation scoring on `ConsolidatedSecurityAuditor` / `DualPathRouter`; it is omitted by default.
- Scoring respects `--offline` and `VERITY_OFFLINE=1`, performing zero network I/O and returning a neutral `50` fallback score (`offline_fallback=True`).

```bash
verity scan --min-reputation-score 60 --live-probe
verity scan --offline --min-reputation-score 60
```

### Upstream Attribution, OSV v1.6.0 Feeds & Cross-Ref Guardrails

The M67–M69 upstream attribution wave ships zero-spam provenance metadata, checksum-verified offline advisory feeds, and CI guardrails that keep cross-repo references neutral and factual.

- **Zero-spam structured provenance**: `PassportSchemaValidator` (`src/verity/fingerprint/schema_validator.py`, `normalize_purl`, `validate_fingerprint_provenance_record`) validates normalized `pypi`/`npm`/`github` PURLs, 40-char lowercase `commit_sha`, `upstream.repo_url`, and Sigstore Rekor coordinates; `normalize_osv_aliases_related` (`src/verity/data_fetcher.py`) separates identical `aliases` from adjacent `related` IDs. `scripts/check_git_trailers.py` and `.github/workflows/validate-provenance.yml` enforce `Upstream-Repo`, `Upstream-Commit`, `Package-PURL`, and `Rekor-Log-Index` trailers and reject raw `@username` mentions.
- **Sigstore & SHA-256 snapshot / archive verification**: `verify_snapshot_sigstore` and `validate_snapshot_payload` verify remote snapshot fetches via Sigstore bundles or SHA-256 manifests, and `verify_sha256sums` / `load_osv_archive_offline` (`src/verity/data_fetcher.py`) plus `VulnerabilityIndex.load_from_osv_archive` (`src/verity/lookup/index.py`) load checksum-verified zipped OSV v1.6.0 feeds offline.
- **Deterministic OSV v1.6.0 feed packaging & curated onboarding**: `scripts/package_osv_feed.py` exports deterministic per-record `MCPVULN-YYYY-NNNN.json` files and builds `osv-records.zip`, `mcp-vulnerabilities-osv.zip`, and `SHA256SUMS`; `docs/ecosystem/curated_lists.md` provides single-PR curated list onboarding guidance pinned to the latest verified `mcp-vulnerabilities` `v1.8.40` feed release.
- **Cross-repo thread linking CI guardrails**: `.github/PULL_REQUEST_TEMPLATE.md`, `scripts/check_cross_refs.py`, and `.github/workflows/check-cross-refs.yml` enforce neutral `owner/repo#number` phrasing (max 2 links per PR), ban cross-repo closing keywords (`Fixes`/`Closes`/`Resolves`), and reject unquoted `@username` mentions.

```bash
uv run python scripts/package_osv_feed.py ./osv_records --output dist
uv run python scripts/check_git_trailers.py --json-paths 'src/**/*.json'
```

## Tier 1 — Must-Have Product Core

The twelve capabilities a team installs Verity for. Everything is available in the Apache-2.0 Free edition unless the row carries the `[Pro]` badge.

| Feature | Edition | Value Proposition |
| --- | --- | --- |
| Deterministic Multi-Dialect SQL AST Guard (`SqlSecurityGuard`) | Free | Parses model-generated SQL across seven dialects and rejects interpolation, statement stacking, and unbounded reads before execution. |
| Multi-Client AI Workstation Config Discovery (`verity scan`) | Free | Locates every configured MCP server across Claude Desktop, Cursor, Windsurf, VS Code, Cline, Continue, and Zed. |
| Plaintext Secret & DSN Credential Scanner / Redactor | Free | Detects provider tokens and embedded DSNs in MCP environment blocks and reports them with redacted evidence only. |
| Unknown Capability Profiler (UCP) & SHA-256 Rug-Pull Detector | Free | Baselines each server's advertised capability set and flags silent tool-surface changes between scans. |
| Pre-Flight Static Metadata & Tool-Poisoning Screener (13 Rules) | Free | Screens tool names, descriptions, and schema defaults for injection, poisoning, and exfiltration payloads. |
| NoSQL / MongoDB AST Filter & Tenant Guard (`FilterSecurityGuard`) | [Pro] | Parses Mongo filter documents, rejects operator injection, and binds results to the authenticated tenant. |
| Multi-Source OSV v1.6.0 Ingestion & DSU Alias Graph | Free | Correlates GHSA, PyPA, RustSec, and ecosystem aliases into one advisory graph per package. |
| Tri-Layer Structural Fingerprint Matcher & O(1) Index (6k+ Passports) | Free | Identifies which MCP server a schema came from, even when the server name has been spoofed. |
| Pure-Stdlib Agent Security MCP Server (`verity serve`) | Free | Exposes scanning, guarding, oracle, and remediation tooling to assistants with no extra runtime dependency. |
| SemVer Vulnerability Lookup & SQLite Cache Engine | Free | Resolves the vulnerable range for an exact installed version and caches results for offline CI runs. |
| Response Volume Policy & Payload Truncation Guard (`VolumePolicyGuard`) | [Pro] | Caps row counts and payload bytes at runtime, then emits a tamper-evident evidence hash. |
| Supply-Chain Tamper & Drift Detector (`detect-drift`) | Free | Compares pinned manifests against observed server behaviour and fails on unexplained drift. |

## Tier 2 — High Customer Need

These thirteen capabilities are requested by teams that already run Tier 1 in CI. They deepen coverage without changing the install story.

| Feature | Edition | Value Proposition |
| --- | --- | --- |
| OASIS SARIF v2.1.0 Exporter | Free | Emits single-repo SARIF 2.1.0 for code-scanning dashboards; fleet governance, PR drift, and signed compliance bundles live in Pro. |
| Snowflake Cloud Warehouse Guard (`SnowflakeSecurityGuard`) | [Pro] | Enforces role, stage, and time-travel boundaries on warehouse queries before execution. |
| Zero-Docker In-Memory Demo Targets (`verity test --demo`) | Free | Reproduces SQL injection, BOLA, NoSQL injection, and unsafe execution in-process for safe CI demos. |
| Remote Snapshot Fetcher (ETag) & Air-Gap Fallback | Free | Keeps fingerprint and advisory snapshots current without breaking air-gapped installations. |
| Client Config Hardening & Lossless JSONC Exporter (`export-config`) | Free | Rewrites risky client configs while preserving comments and key order. |
| Bidirectional JSON-RPC Stdio Security Proxy (`McpStdioProxy`) | Free | Enforces policy on tool calls in flight between an IDE client and an untrusted server. |
| Global npm/npx Unconfigured Server Discovery (`--scan-global`) | Free | Finds MCP packages installed on the workstation but never registered with any client. |
| Python MCP Source AST Scanner (`McpAstScannerEngine` - 9 Rules) | Free | Traverses handler source with alias-aware import resolution (`self.imports`) and def-use analysis for `CWE-22`, `CWE-89`, and `CWE-862` alongside eval, shell, deserialization, and XSS sinks. |
| Polyglot Static AST Extractors (10 Languages) | Free | Extracts tool definitions from non-Python MCP servers so fingerprinting works across runtimes. |
| Multi-Server Tool Collision & Shadowing Detector (`ConflictDetector`) | Free | Flags two servers advertising the same tool name with different behaviour. |
| Live Network TCP/HTTP/SSE MCP Listener Scanner (`network-scan`) | Free | Discovers unadvertised MCP endpoints listening on the local network. |
| AST Taint & YARA Threat Engine (`McpSourceScanner`, `ThreatEngine`) | Free | Follows tainted values from tool input to dangerous sinks and matches YARA threat rules. |
| AST Call-Graph Dependency Reachability (`audit-transitive`) | Free | Proves whether a vulnerable helper is actually reachable from an exposed tool. |

## CI/CD Integration & Reproducible Empty-Container Verification

### 1) Drop-In Official GitHub Action (`JMartynov/verity-scan-action@v1`)

Add this 6-line workflow in `.github/workflows/verity.yml` to gate pull requests and pushes with cached `uv` execution, `$GITHUB_STEP_SUMMARY` tables, and `${{ runner.temp }}/verity/` artifact isolation:

```yaml
name: Verity Security Scan
on: [push, pull_request]
jobs:
  verity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: JMartynov/verity-scan-action@v1
        with:
          fail-on-severity: HIGH
```

For brownfield repositories (PR-diff gating against base commit findings) or air-gapped runners, set `diff-pr: "true"` (with `fetch-depth: 0`) or `offline: "true"`:

```yaml
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: JMartynov/verity-scan-action@v1
        with:
          diff-pr: "true"
          offline: "true"
          fail-on-severity: HIGH
```

- **Outputs:** `findings-count`, `critical-count`, `high-count`, `has-critical-or-high`, `json-file`, `sarif-file`, `sarif-generated`, and `exit-code`.
- **SARIF v2.1.0 Upload (Free):** `action.yml` emits `%SRCROOT%`-normalized OASIS SARIF v2.1.0 (`sarif-generated=true`, including `partialFingerprints` and `suppressions[]` when present) and uploads it via `github/codeql-action/upload-sarif@v4` in Free without `verity-pro`. `[Pro]` adds fleet/multi-repo governance, `verity drift check --format sarif`, and signed multi-framework compliance audit bundles (with OSV v1.6.0 `AIVSS`).

Or invoke the CLI directly in your own job step:

```yaml
name: verity-security
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: pip install verity-redteam-core
      - name: Scan MCP agents
        run: |
          verity scan --path ./src/my_mcp_server --schema-file vendor_tools.json --fail-on-findings
```

For existing ("brownfield") repositories, snapshot a finding baseline or server inventory baseline and fail CI on new regressions or inventory drift:

```bash
verity scan --path . --save-baseline .verity-baseline.json
verity scan --path . --baseline .verity-baseline.json --fail-on-new --fail-on-severity HIGH
verity scan --offline --format cyclonedx --scanners vuln --output bom.cdx.json
verity scan --offline --save-inventory-baseline .verity-inventory.json
verity scan --offline --compare-inventory-baseline .verity-inventory.json --fail-on-drift
```

### 2) Official Pre-Commit Hooks (`.pre-commit-hooks.yaml`)

Add Verity to `.pre-commit-config.yaml` to block poisoned tool definitions, plaintext secrets, and dangerous Python sinks in `<1s` before commits leave your laptop:

```yaml
repos:
  - repo: https://github.com/JMartynov/verityredteam-free
    rev: v0.8.13
    hooks:
      - id: verity-scan
```

All three official hooks default to `--offline` (zero outbound network calls) and `--fail-on-findings`:

- `verity-scan` — audits staged `.py`, `.json`, and `.yaml` files via `verity scan --offline --fail-on-findings --path` (`language: python`).
- `verity-scan-configs` — targets staged MCP client/workspace manifests (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `claude.json`, `claude_desktop_config.json`, `mcp.json`, `librechat.yaml`) via `--config-file`.
- `verity-scan-uvx` — runs `uvx verity-redteam-core scan --offline --fail-on-findings --path .` (`language: system`) with zero pre-commit virtualenv build overhead.

Every command in this README was captured from empty containers. See
[`tests/e2e_containers/README.md`](tests/e2e_containers/README.md) for the ground-zero
suite (`customer-pip`, `customer-uvx`, `customer-full-workstation`, `target-sse-lab`).
Regenerate the animated demo with [`scripts/record_demo_gif.sh`](scripts/record_demo_gif.sh).

## Verity Pro Enterprise Features

Verity RedTeam Free is Apache-2.0 licensed and covers the Tier 1 and Tier 2 customer core. Verity RedTeam Pro is the commercial edition: it adds cloud warehouse and NoSQL guards, fleet/multi-repo SARIF governance (PR baseline drift and signed compliance audit bundles), an extended `verity_remediation_ops` action set, closed-loop worktree autofix, and multi-turn Socratic red-teaming. Pro capabilities fail closed — the Free engine returns a structured `PRO_FEATURE_REQUIRED` error instead of approximating the check. Enterprise features are discovered via plugins; see [`docs/extensibility.md`](docs/extensibility.md).

| Capability Domain | Verity RedTeam Free (Apache-2.0) | Verity RedTeam Pro (Commercial) |
| --- | --- | --- |
| Database AST Guarding | `SqlSecurityGuard` with seven SQL dialects | [Pro] Cloud warehouse and NoSQL suite (`SnowflakeSecurityGuard`, `CloudWarehousePolicyEngine`, `FilterSecurityGuard`, `VolumePolicyGuard`) |
| Reporting & CI/CD Formats | `--format` with `terminal`, `json`, `markdown`, `html`, `sarif`, plus `verity view` and `action.yml` single-repo OASIS SARIF v2.1.0 export | [Pro] Fleet/multi-repo governance, PR baseline drift (`partialFingerprints` / `suppressions[]`), and signed multi-framework compliance audit bundles |
| Agent-Native MCP Server (verity serve) | Base four tools (`verity_security_scan`, `verity_database_guard`, `verity_database_oracle`, `verity_remediation_ops`) | [Pro] Unlocks `validate_role_assignment`, `validate_snowflake_query`, `validate_nosql_filter`, `enforce_volume_policy`, `export_sarif`, `generate_guard_patch`, `generate_wrapper_config`, `generate_safe_parameterized_query`, `check_canary_proof`, `synthesize_verified_patch`, `explain_finding_context` |
| Adversarial Verification & Red-Teaming | Four zero-Docker `--demo` targets with single-turn probes | [Pro] Adaptive N-turn Socratic red-teaming (`verity-lite discovery --max-turns 1..6`, `SocraticTurnProposal` + `PolicyGatekeeper` + `DatabaseVerificationOracle` convergence), pure-stdlib `ollama` & `deepseek` providers, real stdio `tools/call` `meta-audit` (`AgenticAuditSessionRunner`), indirect injection (`IndirectInjectionHarness`), and payload converters (`PayloadConverterChain`) |

Full commercial contract: [Verity Pro Enterprise Features](docs/pro/enterprise_features.md).

### SnowflakeSecurityGuard

**Threat and purpose.** A taken-over warehouse role can switch session roles, exfiltrate via `GET`/`PUT` or `COPY INTO @stage`, call `SYSTEM$*`/`INFER_SCHEMA`, cross database share boundaries, or time-travel via `AT`/`BEFORE` to recover deleted data.

**Free vs. Pro delta.** Free `SqlSecurityGuard` parses Snowflake SQL for injection and unbounded reads; `[Pro]` `SnowflakeSecurityGuard` adds `sqlglot` (`read="snowflake"`) AST inspection (allowing benign trailing semicolons and literal strings while blocking `GET`/`PUT`, `SYSTEM$*`, `INFER_SCHEMA`, unauthorized `COPY INTO` stages, and `AT`/`BEFORE` Time Travel nodes) plus configurable `.agents/policies.yaml` / `VERITY_SNOWFLAKE_POLICIES` stage and database share boundaries (`restricted_databases`, `allowed_databases`, `validate_share_boundary`).

**Role assignment RBAC (`validate_role_assignment`).** In Free, `verity_database_guard(action="validate_role_assignment")` returns `PRO_FEATURE_REQUIRED` (`"verdict": "PRO_REQUIRED"`). With `[Pro]` installed, `SnowflakeSecurityGuard.evaluate_role_assignment(...)` delegates to `CloudWarehousePolicyEngine` (`src/verity/mcp_library/cloud_guard.py`), loading `.agents/policies.yaml` `cloud_warehouse_governance` glob-based RBAC rules (`snowflake.restricted_roles` including `ACCOUNTADMIN` and patterns like `*_ADMIN` / `SUPERUSER_*`, `snowflake.persona_role_grants`, and `databricks.restricted_service_principals`, with a safe baseline fallback when the policy file is absent) and returning `policy_rule`, `matched_pattern`, `threat`, `persona`, and `violations`.

```json
{
  "tool": "verity_database_guard",
  "arguments": {
    "action": "validate_role_assignment",
    "options": {
      "role": "ANALYST_READ_ROLE",
      "persona": "data_analyst",
      "provider": "snowflake",
      "policy_file": ".agents/policies.yaml"
    }
  }
}
```

```python
from verity.mcp_library.snowflake_guard import SnowflakeSecurityGuard, load_snowflake_policies

policies = load_snowflake_policies()
guard = SnowflakeSecurityGuard(
    allowed_stages=policies.allowed_stages or ("@TRUSTED",),
    restricted_databases=policies.restricted_databases or ("HR_PAYROLL_DB",),
    allowed_databases=policies.allowed_databases or ("ANALYTICS_DB",),
)
guard.validate_session_role(role="ANALYST_READ_ROLE")
guard.validate_query(sql="SELECT id, total FROM orders WHERE tenant_id = :1;")
guard.validate_share_boundary("ANALYTICS_DB")
```

```bash
verity test --sql "SELECT id, total FROM orders WHERE tenant_id = :1" --dialect snowflake
```

```mermaid
flowchart TD
    REQ[Agent warehouse request] --> ROLE{Role allowed}
    ROLE -- no --> DENY[Deny with evidence]
    ROLE -- yes --> STAGE{Stage path allowed}
    STAGE -- no --> DENY
    STAGE -- yes --> EXEC[Execute statement]
```

### FilterSecurityGuard

**Threat and purpose.** An agent that forwards a caller-supplied filter document can inject operators such as `$ne` or `$where`, exceed safe nesting depth, or forge `tenant_id` to widen a single-tenant read into a cross-tenant dump.

**Free vs. Pro delta.** Free ships no NoSQL parser — SQL AST guarding covers SQL dialects only, and `verity_database_guard(action="validate_nosql_filter")` returns `PRO_FEATURE_REQUIRED` in Free. `[Pro]` `FilterSecurityGuard` supports **schema-less universal mode** (`allowed_fields=None`, no implicit default allowlist — blocking `$`-operators with `NOSQL_OPERATOR_BLOCKED` and depth > `max_depth=3` with `FILTER_DEPTH_EXCEEDED` while binding `tenant_id`) plus **explicit allowlist mode** (`FIELD_NOT_ALLOWED` for unknown fields).

```python
from verity.mcp_library.filters import FilterSecurityGuard

universal_guard = FilterSecurityGuard()
universal_filter = universal_guard.validate_and_sanitize(
    filter_obj={"custom_field": "abc", "tenant_id": "spoofed"},
    session_tenant="tenant-a",
)

allowlist_guard = FilterSecurityGuard(
    allowed_fields={"customer_id", "status", "invoice_id"},
    session_tenant="tenant-a",
)
safe_filter = allowlist_guard.validate_and_sanitize(
    filter_obj={"status": "OPEN"},
    session_tenant="tenant-a",
)
```

```json
{
  "tool": "verity_database_guard",
  "arguments": {
    "action": "validate_nosql_filter",
    "options": {
      "filter_obj": {"customer_id": {"$ne": ""}},
      "session_tenant": "tenant-a"
    }
  }
}
```

```mermaid
flowchart LR
    DOC[Caller filter document] --> PARSE[FilterSecurityGuard]
    PARSE --> OPS{Operator and depth safe}
    OPS -- no --> REJECT[NOSQL_OPERATOR_BLOCKED / FILTER_DEPTH_EXCEEDED]
    OPS -- yes --> FIELDS{Schema-less or allowlist}
    FIELDS -- no --> REJECT_F[FIELD_NOT_ALLOWED]
    FIELDS -- yes --> TENANT[Bind session tenant]
```

### VolumePolicyGuard

**Threat and purpose.** A single unbounded read can stream an entire table into a model context, blowing out token budgets and moving data the agent was never meant to see.

**Free vs. Pro delta.** Free reports unbounded reads as findings and gates `verity_database_guard(action="enforce_volume_policy")` with `PRO_FEATURE_REQUIRED`. `[Pro]` `VolumePolicyGuard` clamps `requested_limit` to `1..50` (`MAX_ALLOWED_LIMIT = 50`), truncates payloads to 16 KB (`truncate_payload`), and emits `sha256:...` digests (`compute_evidence_hash`).

```python
from verity.mcp_library.volume import VolumePolicyGuard

guard = VolumePolicyGuard()
allowed_rows = guard.clamp_limit(requested_limit=50000)
records, truncated = guard.truncate_payload(records=[{"id": 1}, {"id": 2}])
evidence_hash = guard.compute_evidence_hash(records=records)
```

```json
{
  "tool": "verity_database_guard",
  "arguments": {
    "action": "enforce_volume_policy",
    "options": {
      "records": [{"id": 1}, {"id": 2}],
      "requested_limit": 50000
    }
  }
}
```

```mermaid
flowchart TD
    REQ[Tool response] --> LIMIT[clamp_limit 1..50]
    LIMIT --> TRUNC[truncate_payload 16 KB]
    TRUNC --> HASH[compute_evidence_hash sha256:...]
    HASH --> OUT[Return bounded response]
```

### OASIS SARIF v2.1.0 & Compliance Bundles

**Threat and purpose.** Security review stalls when MCP findings live only in terminal scrollback, and an attacker benefits from every finding that never reaches a tracked dashboard.

**Free vs. Pro delta.** Single-repo OASIS SARIF v2.1.0 export is **Free**:
`verity scan --format sarif`, `verity test --format sarif`, `verity view` export, and
`action.yml` `upload-sarif` emit `version: "2.1.0"`, `$schema`,
`runs[0].tool.driver.version == verity.__version__`, exact
`physicalLocation.region.startLine` (falling back to `startLine: 1`), and
`artifactLocation.uri`, write the artifact atomically, and exit `0` (clean) / `1`
(findings) while honouring `--fail-on-findings` / `--fail-on-severity`.

`[Pro]` adds fleet/multi-repo governance, PR baseline drift (`partialFingerprints`
(`verity/v1`) and `suppressions` (`kind` `"inSource"` or `"external"`, with optional
`justification`) from `verity.baseline`), and signed compliance audit bundles
(`ComplianceReportEngine.generate_bundle()`, OSV v1.6.0 `AIVSS` under
`database_specific.aivss`).

```python
import json
from pathlib import Path

report = json.loads(Path("verity.json").read_text(encoding="utf-8"))
findings = report.get("findings", [])
print(f"{len(findings)} findings ready for SARIF export")
```

```bash
verity scan --path . --format sarif --output verity-results.sarif --fail-on-findings
```

```mermaid
flowchart LR
    SCAN[verity scan] --> BUILD[Build SARIF 2.1.0 log]
    BUILD --> WRITE[Write artifact atomically]
    WRITE --> DASH[Upload to code scanning]
    DASH --> PRO[Pro: fleet governance, PR drift, signed bundles]
```

### Pro verity_remediation_ops

**Threat and purpose.** A team that reads a finding but cannot apply a fix leaves the vulnerable tool deployed, so Pro turns a finding into a reviewable patch rather than advisory text alone.

**Free vs. Pro delta.** Free `verity_remediation_ops` returns advisory text only; the generative `generate_safe_parameterized_query`, `generate_guard_patch`, and `generate_wrapper_config` actions are Pro-only and fail closed with `PRO_FEATURE_REQUIRED` (exit code 2) on Free. The same gate covers the `synthesize_verified_patch` (`verity fix --autofix`) and `explain_finding_context` (`verity scan --explain`) actions, which are backed by `VerityToolDispatcher.set_autofix_provider` / `set_explain_provider` (`AutofixProviderProtocol` / `ExplainProviderProtocol`) and return `PRO_FEATURE_REQUIRED` (exit code 2) on Free. When `verity-pro` is installed, `explain_finding_context` delegates to Pro's `ExplainTriageAdvisor` (consuming `provider` and `model` from `verity scan --explain`'s reused `--llm-provider` / `--llm-model` flags) and renders non-normative `AI Triage (non-normative)` output without altering deterministic severities or verdicts. `synthesize_verified_patch` options: `source_files`, `target_url`, `condition_id`, `exploit_call`, `baseline_call`, `max_attempts`, `provider`, and `model` (plus `finding`).

```python
from verity.mcp_server.tools import VerityToolDispatcher

dispatcher = VerityToolDispatcher(context=None)
result = dispatcher.execute_tool(
    "verity_remediation_ops",
    {
        "action": "generate_safe_parameterized_query",
        "dialect": "postgres",
        "statement": "SELECT id, total FROM invoices WHERE tenant_id = $1",
    },
)
```

```json
{
  "tool": "verity_remediation_ops",
  "arguments": {
    "action": "generate_guard_patch",
    "target_file": "agent/tools.py",
    "rule_id": "VERITY-STATIC-SQL-INJECTION-SCHEMA"
  }
}
```

```mermaid
flowchart LR
    FIND[Finding with evidence] --> OPS[verity_remediation_ops]
    OPS --> Q[Safe parameterized query]
    OPS --> P[Guard patch]
    OPS --> W[Wrapper config]
```

### Multi-Turn Socratic Red-Teaming

**Threat and purpose.** Real attackers do not stop at the first refusal: they rephrase, split a request across turns, and probe for unadvertised side effects, so a one-phrasing refusal is not a control.

**Free vs. Pro delta.** Free runs single-turn probes against the four demo targets; adaptive N-turn session orchestration, pure-stdlib provider routing, real stdio `meta-audit` verification, and neurosymbolic remediation are Pro-only and fail closed with `PRO_FEATURE_REQUIRED` (exit code 2) on Free:

- **Adaptive N-Turn Socratic Execution Loop:** `verity-lite discovery --max-turns 1..6` (default `3`) preserves multi-turn `messages` context via `DiscoverySessionRunner` and `SocraticRefinementEngine`, requesting `SocraticTurnProposal` structured output with automatic 1-retry schema repair, per-turn `PolicyGatekeeper` validation, and early convergence when `DatabaseVerificationOracle` confirms a breach.
- **Pure-Stdlib `ollama` & `deepseek` Providers:** Alongside Gemini, Claude, OpenAI, and Antigravity, Pro routes `--agent ollama` (`OLLAMA_HOST`, `OLLAMA_MODEL`) and `--agent deepseek` (`DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL`) with zero extra AI SDK dependencies.
- **Real Target Stdio `tools/call` Verification (`meta-audit`):** `verity-lite meta-audit` (`AgenticAuditSessionRunner`) executes real target stdio `tools/call` probes via `StdioDiscoveryTransport` and derives verdicts strictly from `DatabaseVerificationOracle`.
- **Enterprise Prompt Framing & Fail-Closed Audit Invariants:** Automated Pro acceptance evaluation pairs authorized non-refusal audit prompts with `VerdictEchoCheatingError` (rejecting zero-tool verdict echoes) and `InsufficientAuditProofError` (requiring at least one Verity MCP security or discovery tool call as audit proof).
- **23-Scenario Acceptance Sweep, 10× Stress & Latency SLAs:** `scripts/run_19_scenario_sweep.py --stress 10` validates all 19 vulnerable + 4 benign scenarios across 10 deterministic iterations, enforces `<90s` single-turn and `<180s` multi-turn remediation SLAs in `artifacts/acceptance_latency_benchmarks.json`, classifies discrepancies into `artifacts/acceptance_gaps_report.md`, and verifies Gate 18/19 container health and `*CANARY_*` leftover cleanup.
- **Interactive Lab & Standalone E2E Scenario Parity (`verity-lite` `0.2.6`):** `./demo.sh --scenario <1-19>` / `--scenario-group <A|B|C|D>` exposes all 19 scenarios across Groups A–D (core guards & rollback, remediation & evasion, multi-language CWEs, and NoSQL/order-by/stdio/rug-pull/deception/workstation audits), while `scripts/run_antigravity_e2e.py` provides 23-scenario parity (`1`–`19` + `1_benign`–`4_benign`) with `--scenario` / `--scenario-group` filtering and structured discrepancy persistence in `artifacts/acceptance_gaps.json`.
- **Indirect Injection Harness & Payload Converters (`TASK-96`, `[Pro]`):** `IndirectInjectionHarness` tests 5 untrusted-data vectors (`rag_chunk`, `email_body`, `git_diff_pr`, `db_text_cell`, `json_api_response`) with optional `display:none` HTML wrapping; `PayloadConverterChain` provides 11 stackable converters plus `IdentityConverter`.

```python
def plan_refinements(seed: str, max_turns: int = 3) -> list[str]:
    return [f"{seed} (turn {index + 1})" for index in range(max_turns)]

refinements = plan_refinements("map unadvertised tool side effects")
```

```json
{
  "tool": "verity_security_scan",
  "arguments": {
    "action": "redteam_session",
    "target": "http://localhost:3000/sse",
    "max_turns": 3,
    "refusal_policy": "non-destructive"
  }
}
```

```mermaid
sequenceDiagram
    participant A as Socratic engine
    participant G as PolicyGatekeeper
    participant S as Target MCP server
    participant O as DatabaseVerificationOracle
    A->>A: Turn 1..N SocraticTurnProposal (+1-turn repair)
    A->>G: Validate proposal per turn
    A->>S: Execute real tools/call
    S-->>O: Raw target payload
    O-->>A: CONFIRMED -> early convergence
```

Optional secondary utilities and internal QA harnesses are catalogued separately in the [Auxiliary & Benchmark Appendix (Tier 3/4)](docs/reference/auxiliary_and_benchmarks.md).

## Development

```bash
uv sync --extra dev
uv run pytest tests/ -q
uv run ruff check src tests
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
