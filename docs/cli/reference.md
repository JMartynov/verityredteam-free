# CLI Reference

Complete reference for the `verity` command line: options, exit codes, environment variables, output formats, and CI integration.

## Command tree

~~~text
verity
├── scan    static audit of MCP/LLM configs and source trees
├── test    isolated payload tests for CWE-89/639/943/94
├── serve   expose the scanner over a transport
├── view    local web control center & report explorer
├── init    interactive onboarding wizard & project scaffolding
├── fix     safe MCP configuration remediation
├── drift   continuous workstation config drift & secret daemon
├── doctor  local workstation diagnostics (opt-in smoke & keychain probes)
└── mcp     register or restore the Verity MCP server in client configs
~~~

## Global conventions

- Long options only. Both `--flag=value` and `--flag value` are accepted.
- `--format` accepts `terminal`, `json`, `markdown`, `html`, `cyclonedx`, `spdx`, or `sarif` for `scan` (single-repo `sarif` is Free); `test` accepts `terminal`, `json`, `markdown`, or `html`.
- `cyclonedx`, `spdx`, and `sarif` outputs all dynamically stamp `verity.__version__`: CycloneDX 1.6 `metadata.tools.components[].version`, SPDX 2.3 `creationInfo.creators` as `Tool: Verity-<verity.__version__>`, and SARIF 2.1.0 `runs[0].tool.driver.version`.
- `terminal` is the default for both `scan` and `test`.
- Color is enabled only when stderr is a TTY and `NO_COLOR` is unset.
- Reports go to stdout (or `--output`); diagnostics and progress go to stderr.
- Every command supports `--help`, and the root command supports `-V` / `--version` (prints `verity 0.8.15` and exits `0`).
- Repeated scans and tests are deterministic: the same input produces the same fingerprints.

### Global options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `-V`, `--version` | flag | — | Print `verity 0.8.15` and exit 0 |
| `--help` | flag | — | Print help for the command and exit 0 |

### Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | success | Completed; no blocking findings |
| `1` | findings | Findings present with `--fail-on-findings`, `--fail-on-non-compliant` failed, or `verity test` reported a vulnerable case |
| `2` | usage / Pro gate | Invalid flag, unknown command, inventory drift with `--fail-on-drift`, or gated `[Pro]` feature (`PRO_FEATURE_REQUIRED`) |
| `3` | config | Unreadable or invalid config, schema, or dialect file |
| `4` | target | Target unreachable, refused, or timed out (`--url`, `--live-probe`) |
| `5` | internal | Unhandled internal error |

Exit codes are stable across minor releases. Scripts may rely on them.

When a command exits `2`, it emits the standardized structured error envelope described in [Structured error envelope](#structured-error-envelope-exit-2) on stdout (or `--output`); human diagnostics remain on stderr.

### Environment variables

| Variable | Commands | Default | Description |
| --- | --- | --- | --- |
| `VERITY_CONFIG_FILE` | scan | — | Default for `--config-file` |
| `VERITY_SCHEMA_FILE` | scan | — | Default for `--schema-file` |
| `VERITY_FORMAT` | scan, test | auto | Default for `--format` |
| `VERITY_OUTPUT` | scan, test | stdout | Default for `--output` |
| `VERITY_OFFLINE` | scan | unset | Set to `1` to enable air-gapped offline mode using bundled snapshots; `--offline` sets it to `1` for the run |
| `VERITY_FAIL_ON_FINDINGS` | scan | `0` | When `1`, behaves like `--fail-on-findings` |
| `VERITY_BASELINE` | test | — | Default for `--baseline` |
| `VERITY_TEST_AUTHORIZATION` | test | — | `Authorization` header supplied to `--url` requests |
| `VERITY_NO_COLOR` | all | — | Any non-empty value disables color |
| `VERITY_LOG_LEVEL` | all | `warn` | Logging verbosity for diagnostics (`error`, `warn`, `info`, `debug`) |
| `VERITY_TRANSPORT` | serve | — | Default for `--transport` |
| `VERITY_MCP_TOKEN` | serve, mcp install | — | Bearer token for `http`/`sse` transports (`Authorization: Bearer <token>`) |
| `VERITY_MCP_AUTH_TOKEN` | serve, mcp install | — | Fallback Bearer token when `VERITY_MCP_TOKEN` is unset |

Precedence, highest first: command-line flag → environment variable → built-in default. `NO_COLOR` (standard) is honored alongside `VERITY_NO_COLOR`.

### Structured error envelope (`exit 2`)

Every command that exits `2` emits a deterministic JSON error envelope to stdout (or `--output`); human diagnostics remain on stderr:

~~~json
{
  "schema_version": "1.0",
  "status": "execution_error",
  "exit_code": 2,
  "command_succeeded": false,
  "error": { "code": "ERR_CONFIG_PARSE", "message": "...", "next_action": "..." }
}
~~~

| Code | Meaning |
| --- | --- |
| `ERR_MISSING_CREDENTIALS` | Required provider/endpoint credentials are missing or invalid |
| `ERR_MODEL_NOT_FOUND` | Requested model identifier is unavailable |
| `ERR_RATE_LIMITED` | Provider or endpoint returned a rate-limit response |
| `ERR_MCP_SERVER_TIMEOUT` | MCP server did not respond within the allotted timeout |
| `ERR_MCP_SCHEMA_DRIFT` | Advertised MCP tool schema diverged from the baseline |
| `ERR_CONFIG_PARSE` | Config, schema, or dialect file could not be parsed |

`error` always carries `code`, `message`, and `next_action`.

---

## verity scan

~~~text
verity scan [--config-file PATH [PATH ...]] [--schema-file PATH] [--path PATH [PATH ...]]
            [--root DIR] [--config PATH] [--ignore-file PATH]
            [--client NAME [NAME ...]] [--scan-global]
            [--scanners LIST] [--typosquat-threshold {1,2,3}] [--min-reputation-score 0-100]
            [--call-analysis | --no-call-analysis] [--reachable-only] [--manifest PATH]
            [--compliance STANDARD] [--fail-on-non-compliant]
            [--save-inventory-baseline PATH] [--compare-inventory-baseline PATH] [--fail-on-drift]
            [--format terminal|json|markdown|html|cyclonedx|spdx|sarif] [--output PATH]
            [--fail-on-findings] [--fail-on-severity LEVEL] [--fail-on LEVEL]
            [--fail-on-new] [--save-baseline PATH] [--baseline PATH]
            [--show-suppressed] [--strict-policy] [--no-inline-ignores]
            [--no-default-ignores] [--offline] [--live-probe] [--protocol-checks]
            [--skills] [--toxic-flows] [--visualize-ansi-codes]
            [--llm-assist] [--llm-provider {ollama,deepseek,openai,anthropic,gemini}] [--llm-model MODEL] [--fail-on-advisory]
            [--explain]
~~~

Statically audits discovered MCP/LLM configuration files (across 17 clients with JSONC `//` and `/* */` comment stripping) and Python source trees. Target code is parsed, never executed.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--config-file` | path... | auto-discover | One or more MCP/LLM config JSON/JSONC/YAML files. When omitted alongside `--path`/`--schema-file`, workstation configs are auto-discovered. Configured `headers` expose only redacted `header_keys` (`DiscoveredServerConfig.header_keys`) and plaintext auth headers trigger `SEC-STATIC-SECRET-IN-CONFIG` (`${ENV_VAR}` placeholders stay clean) |
| `--schema-file` | path | — | JSON Schema for declared tool arguments. Enables static checks such as `VERITY-STATIC-TOOL-POISONING` on tool schemas |
| `--path` | path... | — | One or more Python files, directories, or config files (`.json`/`.yaml`/`.yml`). Directories scan AST sources and discover nested monorepo configs (`**/.cursor/mcp.json`, `**/.vscode/mcp.json`, `**/.mcp.json`, `**/mcp.json`) filtered by `.verityignore` |
| `--root` | dir | auto-discover | Explicit project root for POSIX repo-relative path canonicalization (`--root` → enclosing `.git` → target dir/parent → cwd) |
| `--config` | path | `<root>/verity.toml` | Path to a `verity.toml` policy config (`[scan]`, `[[ignore]]`, `[[allowlists]]`) |
| `--ignore-file` | path | `<root>/.verityignore` | Path to a `.verityignore` file |
| `--client` | name... | all 17 clients | Restrict workstation discovery to specific clients (`claude_desktop`, `claude_code`, `cursor`, `windsurf`, `zed`, `vscode_cline`, `vscode_roo`, `goose`, `continue`, `junie`, `vscode`, `antigravity`, `openhands`, `trae`, `lmstudio`, `librechat`, `workspace`; aliases like `claude-code`, `cline`, `roo-code` accepted) |
| `--scan-global` | flag | off | Also scan globally installed npm / `~/.npm/_npx` MCP packages (opt-in) |
| `--scanners` | list | offline defaults | Comma-separated scanners (`all`, `config`, `vuln`, `secret`, `ast`, `taint`, `typosquat`, `conflict`). Defaults to `config,vuln,secret,ast,typosquat,conflict` (+ `taint` when `--path` is set), or inventory-only when `--format cyclonedx\|spdx` is used without `--scanners` |
| `--typosquat-threshold` | int | `2` | Maximum Damerau-Levenshtein distance (`1`–`3`) for offline BK-Tree typosquatting detection |
| `--min-reputation-score` | int | — | Opt-in package reputation threshold (0–100) for DualPathRouter Path B unknown servers via ReputationScorer; respects VERITY_OFFLINE=1 |
| `--call-analysis` / `--no-call-analysis` | flag | on | Enable or disable AST call-graph reachability analysis for transitive dependency CVEs |
| `--reachable-only` | flag | off | Filter transitive vulnerability findings to only those `REACHABLE` from exposed MCP tools |
| `--manifest` | path | — | Path to a dependency manifest (`package.json`, `requirements.txt`, `uv.lock`, `poetry.lock`, `pyproject.toml`) for transitive reachability |
| `--compliance` | string | — | Evaluate OWASP compliance (`owasp-mcp-top-10` or `owasp-llm-2025`), attach additive `owasp_mcp_id` / `owasp_llm_id` / `owasp_category` fields, emit a scorecard, and emit a standard-scoped `control_matrix` (`tested_passed`, `tested_failed`, `not_applicable_static`) |
| `--fail-on-non-compliant` | flag | off | Exit `1` when the `--compliance` tier is not `COMPLIANT` |
| `--save-inventory-baseline` | path | — | Persist a deterministic server inventory snapshot JSON to this path |
| `--compare-inventory-baseline` | path | — | Diff current discovered server inventory against a saved inventory baseline |
| `--fail-on-drift` | flag | off | Exit `2` when `--compare-inventory-baseline` detects added, removed, or modified servers |
| `--format` | enum | `terminal` | `terminal`, `json`, `markdown`, `html`, `cyclonedx` (CycloneDX 1.6), `spdx` (SPDX 2.3), or `sarif` (single-repo Free) |
| `--output` | path | stdout | Write the report to a file |
| `--fail-on-findings` | flag | off | Exit `1` when at least one active finding is present (alias for `--fail-on-severity INFO`) |
| `--fail-on-severity`, `--fail-on` | enum | — | Exit `1` when any active finding meets or exceeds `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO` (case-insensitive) |
| `--fail-on-new` | flag | off | Exit `1` when active findings not present in `--baseline` appear |
| `--save-baseline` | path | — | Atomically write a canonical `.verity-baseline.json` (`verity-baseline.v1.json`) snapshot of active findings |
| `--baseline` | path | — | Diff active findings against a saved `.verity-baseline.json` baseline |
| `--show-suppressed` | flag | off | Include `suppressed_findings` details in report output |
| `--strict-policy` | flag | off | Require non-empty `reason` / `description` on policy `[[ignore]]`, `[[allowlists]]`, and inline suppressions |
| `--no-inline-ignores` | flag | off | Disable in-source `# verity-ignore` and `# nosemgrep` directives |
| `--no-default-ignores` | flag | off | Disable built-in default ignored directories (`.git`, `.venv`, `node_modules`, etc.) and auto-loaded `.verityignore` |
| `--offline` | flag | off | Enable air-gapped offline mode using bundled snapshots. Sets `VERITY_OFFLINE=1` for the run |
| `--protocol-checks` | flag | off | Enable active MCP protocol and unadvertised-hang checks on HTTP/SSE targets during `--live-probe` (off by default) |
| `--live-probe` | flag | off | Permit outbound probes of endpoints referenced by discovered configs (and run cross-server `ToxicFlowAnalyzer`). Without it, remote HTTP/SSE servers are skipped and recorded in `summary.live_probe_skipped`; in `--format terminal`, when skipped count > 0, a hint is printed to stderr: `Hint: <N> remote MCP server(s) were not live-probed (...). Re-run with --live-probe to inspect remote server capabilities.` |
| `--skills` | flag | off | Scan agent skill / instruction files (`SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`) via `InstructionFileScanner` |
| `--toxic-flows` | flag | off | Analyze tool profiles (`--schema-file` or `--live-probe`) for `VERITY-TOXIC-FLOW-LETHAL-TRIFECTA` and `VERITY-TOXIC-FLOW-POISONED-EXFIL` |
| `--visualize-ansi-codes` | flag | off | Highlight escaped ANSI/Unicode sequences on human TTYs only (`sys.stdout.isatty()`); 4-layer sanitization (`[ANSI:...]`, `\uXXXX`, `<=240` chars, `<untrusted_evidence>` nonce framing) is always on, and this flag is a no-op in JSON, SARIF, MCP, and non-TTY outputs |
| `--llm-assist` | flag | off | Enable the opt-in LLM semantic alignment analyzer. Without it, `verity scan` makes zero HTTP/LLM calls and stays 100% deterministic offline |
| `--llm-provider` | enum | `ollama` | `ollama`, `deepseek`, `openai`, `anthropic`, or `gemini` for `--llm-assist`; also reused by `[Pro]` `--explain` |
| `--llm-model` | string | provider default | Override the provider's default model identifier for `--llm-assist`; also reused by `[Pro]` `--explain` |
| `--fail-on-advisory` | flag | off | Exit `1` when any `ADVISORY_LLM_ASSIST` finding is present |
| `--explain` | flag | off | Explain finding context (`[Pro]`; requires `verity-pro`). Delegates to Pro's `ExplainTriageAdvisor` via `verity_remediation_ops(action="explain_finding_context", ...)`, renders `AI Triage (non-normative)` in Markdown/terminal output without altering deterministic severities or verdicts, and fails closed with `PRO_FEATURE_REQUIRED` (exit code `2`) when `verity-pro` is absent; Free keeps zero LLM dependencies |

### Constraints

- `--live-probe` implies egress from the host.
- `--offline` sets `VERITY_OFFLINE=1` for the run.
- `--save-baseline` and `--baseline` are mutually exclusive (`exit 2`).
- Missing `--config-file`, `--config`, `--ignore-file`, `--baseline`, invalid `--fail-on-severity`, `--strict-policy` violations, or baseline schema mismatches exit `2`.
- Instruction files (`.cursorrules`, `.cursor/rules/*.mdc`, `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`) are routed to `InstructionFileScanner` (`--skills`), not MCP client JSON config discovery (matching upstream `mcp-vulnerabilities >= 1.7.85` routing parity).
- Scan never imports, executes, or evaluates project code.

### Examples

~~~bash
# Default posture scan of the current directory
verity scan

# Multi-file mixed-type scan (ideal for pre-commit)
verity scan --path server.py tools.py .mcp.json --fail-on-severity HIGH

# Explicit config and source root
verity scan --config-file .mcp.json --path server

# Machine-readable report to a file
verity scan --path . --format json --output findings.json

# Brownfield baseline capture and CI regression gate
verity scan --path . --offline --save-baseline .verity-baseline.json
verity scan --path . --offline --baseline .verity-baseline.json --fail-on-new --fail-on-severity HIGH

# CI gate (greenfield)
verity scan --path . --offline --fail-on-findings

# Code-scanning upload [Pro]
verity scan --path . --format sarif --output verity.sarif

# Live probing of referenced endpoints
verity scan --path . --config-file .mcp.json --live-probe

# Filter clients and include global npm packages
verity scan --client claude-code cursor --scan-global --offline

# CycloneDX 1.6 (inventory-only vs vuln-enriched) and SPDX 2.3 SBOM
verity scan --offline --format cyclonedx --output bom.cdx.json
verity scan --offline --format cyclonedx --scanners vuln --output bom-vulns.cdx.json
verity scan --offline --format spdx --output bom.spdx.json

# OWASP MCP Top 10 compliance scorecard & gate
verity scan --path . --offline --compliance owasp-mcp-top-10 --fail-on-non-compliant

# Inventory drift baseline & CI gate (exits 2 on drift)
verity scan --offline --save-inventory-baseline .verity-inventory.json
verity scan --offline --compare-inventory-baseline .verity-inventory.json --fail-on-drift

# Highlight sanitized ANSI / Unicode deception sequences on a human TTY (sanitization is always on)
verity scan --path . --visualize-ansi-codes

# Opt-in LLM semantic alignment (advisory findings gate CI)
verity scan --path . --llm-assist --llm-provider ollama --fail-on-advisory

# Opt-in Path B package reputation scoring
verity scan --min-reputation-score 60 --live-probe
~~~

### Opt-in semantic alignment (`--llm-assist` & `DualPathRouter` UCP Path B)

- `--llm-assist` is off by default: without it, `verity scan` performs zero HTTP/LLM calls and remains fully deterministic and offline.
- `SemanticAssistClient` is pure stdlib (`urllib.request`, no extra AI SDKs) and pre-sanitizes inputs (zero-width stripping, secret redaction, prompt-injection phrase removal).
- Findings are emitted as `VERITY-SEMANTIC-ASSIST-ADVISORY` (`provenance: ADVISORY_LLM_ASSIST`, severity `INFO`) only after exact `evidence_span` substring verification.
- `--llm-provider` accepts `ollama` (default), `deepseek`, `openai`, `anthropic`, or `gemini`; `--llm-model` overrides the provider default.
- `--fail-on-advisory` returns exit `1` when any `ADVISORY_LLM_ASSIST` finding is present.
- `SemanticAssistClient` accepts an optional `org_memory: str = ""` constructor parameter. Non-empty values are pre-sanitized (zero-width stripping, secret redaction, prompt-injection phrase removal, and escaping any closing `</org_memory_advisory>` tag), capped at 8,192 characters, and fenced in `<org_memory_advisory read_only="true">...</org_memory_advisory>` with non-normative advisory framing so they cannot alter deterministic verdicts or bypass `evidence_span` verification. Automatic `.verity-memory.md` discovery and `--memory-file` CLI loading are `[Pro]` features in `verityredteam` (`automation/memory.py`); `verity-redteam-core` only provides this low-level hook.
- `[Pro]` `--explain` reuses `--llm-provider` / `--llm-model`, delegates to Pro's `ExplainTriageAdvisor`, renders a non-normative `AI Triage (non-normative)` section without altering deterministic severities or verdicts, and is also exposed as opt-in `explain: "true"` on `verity-scan-action` when `verity-pro` is included in `extra-packages`.
- `ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)` routes non-empty `live_cap.tools` through `DualPathRouter.route_server(...)` for UCP Path B classification.
- `--min-reputation-score` enables `ReputationScorer` Path B scoring (`REPUTATION-LOW-SCORE`, `REPUTATION-TYPOSQUAT-SUSPECT`); `VERITY_OFFLINE=1` / `--offline` returns a neutral `50` fallback with zero network I/O.

### Brownfield baselines (`.verity-baseline.json`)

- **Schema (`verity-baseline.v1.json`)**: `--save-baseline` writes `schema_version: "1.0"`, `generated_by`, and deterministic `entries` sorted by `(file_path, rule_id, fingerprint)` atomically via a temporary file and `os.replace()`. No `scan_duration_ms`, timestamps, absolute machine paths, or plaintext secrets are stored.
- **Pre-redaction fingerprints (`verity:v1:<16-hex>_<occ>`)**: Computed before secret scrubbing so AST findings survive line shifts, duplicate findings disambiguate via `_0`/`_1`, and rotating a secret invalidates its baseline entry without storing plaintext credentials.
- **Schema-mismatch guard (`exit 2`)**: `verity scan --baseline` rejects `verity test` rug-pull hash maps (`{tool: sha256}`) with exit code `2`, and `verity test --baseline` rejects `verity-baseline.v1.json` scan baselines with exit code `2`.

### Ignore rules, policy config & inline suppressions

- **`.verityignore`** (`--ignore-file`): Supports gitignore-style globs, `:include .gitignore` (with cycle and root-escape protection), top-to-bottom `!pattern` negation, and `--no-default-ignores`. Applied to both AST path walks and nested monorepo config discovery.
- **`verity.toml`** (`--config`): Parsed with stdlib `tomllib`.
  - `[scan]`: default `fail_on` / `fail_on_severity` (`min_severity`, `baseline`, `fail_on_new`).
  - `[[ignore]]`: match by `id` (including OSV/CVE `aliases`), `paths`, `servers`, or `fingerprint`, with `reason` and optional `expires = "YYYY-MM-DD"`. Expired rules re-activate findings and emit `expired_ignore_warnings`.
  - `[[allowlists]]`: match `paths`, `servers`, `stopwords`, and `regexes` against `regex_target` (`secret`, `match`, or `line`) with `description`.
- **Inline suppressions**: `# verity-ignore`, `# verity-ignore: RULE_1, RULE_2 -- <reason>`, and `# nosemgrep: <rule-id>` on the finding line or immediately preceding line tag findings with `suppression: {"kind": "inSource", "source": "inline", ...}` unless `--no-inline-ignores` is set. `--strict-policy` requires a non-empty `reason` / `description`.

### Terminal output

~~~text
verity 0.8.15 — scan
root: /Users/ivan/app
mode: offline (no live probes)

SEVERITY  COUNT
critical  1
high      2
medium    3
low       0
info      1
total     7

CRITICAL  VERITY-STATIC-SHELL-DROPPER  .mcp.json:12     shell: true with interpolated env var
HIGH      SEC-STATIC-SECRET-IN-CONFIG   .mcp.json:8      hard-coded API token
MEDIUM    VERITY-AST-CWE-89-SQLI        app/db.py:58     f-string used in cursor.execute

duration: 1.2s   files: 812   configs: 4
~~~

### JSON output

Envelope fields:

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | string | Report schema version, currently `1.0` |
| `status` | enum | `clean`, `findings_detected`, or `execution_error` |
| `exit_code` | integer | Process exit code matching the command result |
| `command_succeeded` | boolean | `true` on exit `0` or `1`; `false` only on exit `2` |
| `tool.name` | string | Always `verity` |
| `tool.version` | string | Scanner version |
| `scan.path` | string | Resolved scan root |
| `scan.offline` | boolean | Whether egress was disabled |
| `scan.live_probe` | boolean | Whether live probing was enabled |
| `scan.duration_ms` | integer | Wall-clock duration |
| `summary` | object | Counts per severity, `suppressed_counts` (`baseline`, `ignore_file`, `policy`, `inline`, `other`, `total`), optional `new_findings` / `baseline_findings` / `resolved_since_baseline`, `expired_ignore_warnings`, and `live_probe_skipped` (`{"count": <int>, "servers": [{"server_name", "url"?, "transport"?, "config_path"?}, ...]}`, recording remote HTTP/SSE MCP servers skipped when `--live-probe` is not enabled; `{"count": 0, "servers": []}` when `--live-probe` is set or no remote servers are skipped) |
| `findings` | array | Active finding objects (see below) |
| `suppressed_findings` | array | Suppressed finding objects with `suppression` metadata (present when `--show-suppressed` is set) |

Finding object fields:

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Rule identifier, e.g. `VERITY-STATIC-SHELL-DROPPER` or `VERITY-STATIC-TOOL-POISONING` |
| `severity` | enum | `critical`, `high`, `medium`, `low`, `info` |
| `title` | string | Short human description |
| `location` | object | `file`, `line`, `column` |
| `evidence` | string | Snippet explaining the match |
| `remediation` | string | Suggested fix |
| `fingerprint` | string | `sha256:` hash of rule, location, evidence |

~~~json
{
  "schema_version": "1.0",
  "status": "findings_detected",
  "exit_code": 1,
  "command_succeeded": true,
  "tool": { "name": "verity", "version": "0.8.15" },
  "scan": {
    "path": "/Users/ivan/app",
    "offline": true,
    "live_probe": false,
    "duration_ms": 1240
  },
  "summary": { "critical": 1, "high": 2, "medium": 3, "low": 0, "info": 1, "total": 7 },
  "findings": [
    {
      "id": "VERITY-STATIC-SHELL-DROPPER",
      "severity": "critical",
      "title": "Shell execution with interpolated input",
      "location": { "file": ".mcp.json", "line": 12, "column": 5 },
      "evidence": "\"command\": \"npx ... --token $TOKEN\"",
      "remediation": "Pass arguments as an array and avoid shell interpretation.",
      "fingerprint": "sha256:6f1c...e9"
    }
  ]
}
~~~

### Compliance scorecard & control coverage matrix

Passing `--compliance owasp-mcp-top-10` or `--compliance owasp-llm-2025` attaches OWASP identifiers, computes a scorecard under `compliance.categories`, and emits a `control_matrix` implemented in `src/verity/reporting/sbom.py`, scoped to the selected standard with three explicit buckets:

| Bucket | Description |
| --- | --- |
| `tested_passed` | Mapped controls with no matching findings |
| `tested_failed` | Mapped controls with at least one matching finding |
| `not_applicable_static` | Controls not evaluable by static analysis for the selected standard |

The scorecard computes `coverage_pct` and `coverage_ratio` across those buckets, and the
emitted score is capped by coverage (`coverage_cap = round(coverage_pct)`). When coverage
is incomplete, the compliance tier is `PARTIAL_COMPLIANT` rather than `COMPLIANT`.

Markdown reports render the matrix as a `### Control Coverage Matrix` section (`src/verity/reporting/markdown.py`).

`verity test` dynamically feeds its `MCP06`–`MCP10` DAST findings into this compliance feed when active DAST probes (`--active-probe --canary-collection NAME`) or test runs execute, so those controls move from `not_applicable_static` into `tested_passed` / `tested_failed` based on real probe evidence.

### SARIF output

Single-repo OASIS SARIF 2.1.0 export (`verity scan --format sarif`) works in Open-Core Free without `verity-pro`: it emits one `run` per invocation, one `rule` per finding identifier, and one `result` per finding with exact `physicalLocation.region.startLine` (falling back to `1` when line info is absent), `artifactLocation.uri`, `partialFingerprints["verity/v1"]`, and `suppressions[]` (`kind` `"inSource"` / `"external"` with optional `justification` when present on findings). Fleet/multi-repo SARIF governance, `verity drift check --format sarif`, and signed multi-framework compliance audit bundles (`ComplianceReportEngine.generate_bundle()`, pairing SARIF 2.1.0 with OSV v1.6.0 `AIVSS` under `database_specific.aivss`) require `[Pro]` (`verity-pro`).

| Field | Value |
| --- | --- |
| `version` | `2.1.0` |
| `runs[0].tool.driver.name` | `verity` |
| `runs[0].tool.driver.version` | scanner version |
| `runs[0].results[].ruleId` | finding `id` |
| `runs[0].results[].level` | `critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note` |
| `runs[0].results[].locations[0].physicalLocation.artifactLocation.uri` | finding `file_path` / `uri` |
| `runs[0].results[].locations[0].physicalLocation.region.startLine` | finding `line_number` / `line` (fallback `1`) |
| `runs[0].results[].partialFingerprints["verity/v1"]` | finding `fingerprint` |
| `runs[0].results[].suppressions[]` | `kind` (`"inSource"` / `"external"`) and optional `justification` from `verity.baseline` suppressions |

~~~json
{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "verity", "version": "0.8.15" } },
    "results": [{
      "ruleId": "VERITY-STATIC-SHELL-DROPPER",
      "level": "error",
      "message": { "text": "Shell execution with interpolated input" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": ".mcp.json" },
          "region": { "startLine": 12, "startColumn": 5 }
        }
      }],
      "partialFingerprints": { "verity/v1": "verity:v1:6f1c...e9" }
    }]
  }]
}
~~~

### Scan exit codes

| Code | Condition |
| --- | --- |
| `0` | Scan completed; no blocking active findings (or gate threshold not exceeded) |
| `1` | Active findings met or exceeded `--fail-on-severity`/`--fail-on`/`--fail-on-findings`, `--fail-on-non-compliant` failed, or new findings appeared with `--baseline --fail-on-new` |
| `2` | Usage error, missing `--config-file`/`--config`/`--ignore-file`/`--baseline`, baseline schema mismatch, `--strict-policy` error, inventory drift (`--fail-on-drift`), or gated `[Pro]` feature such as `--explain` (`PRO_FEATURE_REQUIRED`, zero partial file writes) |
| `3` | Invalid config, schema, or output path |
| `4` | `--live-probe` could not reach a referenced target |
| `5` | Internal error |

---

## verity test

~~~text
verity test [--demo] [--target NAME]
            [--sql QUERY --dialect DIALECT]
            [--url URL --target FIELD] [--protocol-checks]
            [--header 'Name: Value' ...] [--bearer-token TOKEN]
            [--identify-as CLIENT] [--detect-bait-and-switch]
            [--active-probe --canary-collection NAME]
            [--command TEMPLATE]
            [--format terminal|json|markdown|html] [--output PATH]
            [--save-baseline PATH] [--baseline PATH]
            [--visualize-ansi-codes]
~~~

Runs isolated payload tests for CWE-89 (SQL injection), CWE-639 (insecure direct object reference), CWE-943 (NoSQL injection), and CWE-94 (code injection), as well as authenticated remote probing and client-identity bait-and-switch checks. Payloads are evaluated locally; `--url` is the only mode that performs network I/O.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--demo` | flag | off | Run one canonical case per CWE. With `--target`, run only that case |
| `--target` | string | — | With `--demo`: `sqlite-basic`, `postgres-basic`, `mongo-basic`, or `code-exec-basic` |
| `--sql` | string | — | SQL statement under test |
| `--dialect` | enum | `postgres` | `postgres`, `mysql`, `sqlite`, `duckdb`, `tsql`, `bigquery`, or `snowflake` |
| `--url` | URL | — | Live MCP Streamable HTTP / SSE endpoint to probe |
| `--protocol-checks` | flag | off | Enable active MCP protocol and unadvertised-hang checks on HTTP/SSE targets (off by default) |
| `--header` | string (repeatable) | — | Additional HTTP header (`'Name: Value'`) sent on remote `--url` probes; malformed headers exit `2` and values are scrubbed from all outputs |
| `--bearer-token` | string | — | Bearer token sent as `Authorization: Bearer <token>` on remote `--url` probes (unless `Authorization` is already supplied via `--header`); scrubbed from all outputs |
| `--identify-as` | string | `VerityDiscovery` | Override `initialize.params.clientInfo.name` across both Streamable HTTP/SSE (`--url`) and `stdio` (`--command`) probes |
| `--detect-bait-and-switch` | flag | off | Probe `--url` as `VerityDiscovery`, `claude-desktop`, and `cursor`, comparing canonical SHA-256 `tools/list` digests and emitting `BAIT_AND_SWITCH_DETECTED` (`CRITICAL`, exit `1`) on mismatch |
| `--command` | string | — | Stdio MCP command to probe |
| `--format` | enum | `terminal` | `terminal`, `json`, `markdown`, or `html` |
| `--output` | path | stdout | Write results to a file |
| `--save-baseline` | path | — | Write a baseline of current case verdicts |
| `--baseline` | path | — | Compare verdicts against a saved baseline |
| `--visualize-ansi-codes` | flag | off | Highlight escaped ANSI/Unicode sequences on human TTYs only (`sys.stdout.isatty()`); 4-layer sanitization (`[ANSI:...]`, `\uXXXX`, `<=240` chars, `<untrusted_evidence>` nonce framing) is always on, and this flag is a no-op in JSON, SARIF, MCP, and non-TTY outputs |
| `--active-probe` | flag | off | Enable Tier 2 active DAST probes during `verity test`; requires `--canary-collection` (the canary marker scope) |
| `--canary-collection` | string | — | Collection or table name used as the active-probe canary marker; required alongside `--active-probe` for Tier 2 DAST probes |

### Constraints

- `--dialect` defaults to `postgres`.
- `--url` uses `VERITY_TEST_AUTHORIZATION` if set, and merges configured `headers` / `--header` / `--bearer-token` across Streamable HTTP `POST` and legacy SSE `GET`/`POST` requests.
- Malformed `--header` values (missing `:` or empty header name) exit `2` immediately before any network I/O.
- All `--header` values and `--bearer-token` secrets are scrubbed from terminal, JSON, Markdown, and HTML outputs; `DiscoveredServerConfig.to_dict()` exposes only redacted `header_keys`.
- `--save-baseline` and `--baseline` require `--command` or `--url` and are mutually exclusive; each violation is reported as a `FAIL` result and exits `1`.
- Passing a `verity scan` `.verity-baseline.json` (`verity-baseline.v1.json`) file to `verity test --baseline` triggers the schema-mismatch guard and exits `2`.
- Invalid or missing baseline files exit `1` with a `FAIL` result.
- `--url` connection failures are reported as a `FAIL` result and exit `1`.
- Tier 2 active DAST probes (`--active-probe`) run only when `--canary-collection` supplies the canary marker scope; omitting it keeps `verity test` in its single-turn Tier 1 posture.
- When active DAST probes or test runs execute, their `MCP06`–`MCP10` DAST findings are dynamically fed into compliance reporting (OWASP MCP Top 10 scorecards and SBOM compliance output) so the control matrix reflects executed probes rather than static coverage alone.

### Examples

~~~bash
# Every demo case
verity test --demo

# A single demo target
verity test --demo --target sqlite-basic
verity test --demo --target postgres-basic
verity test --demo --target mongo-basic
verity test --demo --target code-exec-basic

# SQL injection against a dialect
verity test --sql "SELECT * FROM users WHERE name = '%s'" --dialect postgres
verity test --sql "SELECT * FROM users WHERE name = '%s'" --dialect sqlite

# Probe a live authenticated MCP Streamable HTTP / SSE endpoint
verity test --url http://127.0.0.1:8000/sse --bearer-token "$TOKEN" --header "X-Tenant: acme"

# Override clientInfo.name or run differential bait-and-switch detection
verity test --url http://127.0.0.1:8000/sse --identify-as claude-desktop
verity test --url http://127.0.0.1:8000/sse --detect-bait-and-switch --format json

# Command probe
verity test --command 'python3 server.py'
verity test --command 'python3 server.py' --identify-as cursor
verity test --command 'python3 server.py' --visualize-ansi-codes

# JSON output
verity test --demo --format json --output tests.json

# Baseline MCP tool hashes, then gate on drift
verity test --command 'python3 server.py' --save-baseline .verity-test-baseline.json
verity test --command 'python3 server.py' --baseline .verity-test-baseline.json
~~~

### Terminal output

~~~text
verity 0.8.15 — test
mode: demo (4 cases)

CWE-89   SQL injection            vulnerable  payload: ' OR 1=1 --        result: bypass
CWE-639  Insecure direct object   vulnerable  id=1 -> id=2                 result: owner mismatch
CWE-943  NoSQL injection          vulnerable  {"$ne": null}               result: bypass
CWE-94   Code injection           vulnerable  __import__("os").system(..) result: executed

summary: 4 vulnerable, 0 patched, 0 errors
~~~

### JSON output

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | string | `1.0` |
| `status` | enum | `clean`, `findings_detected`, or `execution_error` |
| `exit_code` | integer | Process exit code matching the command result |
| `command_succeeded` | boolean | `true` on exit `0` or `1`; `false` only on exit `2` |
| `tool` | object | `name`, `version` |
| `suite` | string | `demo`, `sql`, `idor`, `command`, or `nosql` |
| `results[]` | array | Probe results wrapper for `--url`/`--command` runs |
| `cases[]` | array | One object per executed case |
| `cases[].cwe` | string | `CWE-89`, `CWE-639`, `CWE-943`, or `CWE-94` |
| `cases[].status` | enum | `vulnerable`, `patched`, `skipped`, `error` |
| `cases[].payload` | string | Payload that was evaluated |
| `cases[].evidence` | string | Why the verdict was reached |
| `cases[].duration_ms` | integer | Evaluation time |
| `protocol_version` | string | Negotiated `protocolVersion` from the target `initialize` response (live `stdio` / `HTTP/SSE` probing) |
| `server_info` | object | `serverInfo` (`name`, `version`, etc.) reported by the target server |
| `warnings` | array | Transport/discovery warnings (for example unexpected stdout noise or fallback diagnostics) |
| `summary` | object | Counts by status |
| `baseline` | object or null | Present when `--baseline`/`--save-baseline` used |

~~~json
{
  "schema_version": "1.0",
  "status": "findings_detected",
  "exit_code": 1,
  "command_succeeded": true,
  "tool": { "name": "verity", "version": "0.8.15" },
  "suite": "demo",
  "results": [],
  "cases": [
    {
      "cwe": "CWE-89",
      "status": "vulnerable",
      "payload": "' OR 1=1 --",
      "evidence": "tautology accepted by evaluator",
      "duration_ms": 3
    }
  ],
  "summary": { "vulnerable": 1, "patched": 0, "skipped": 0, "error": 0 },
  "baseline": null
}
~~~

### Test exit codes

| Code | Condition |
| --- | --- |
| `0` | Completed; no case reported `vulnerable` or `FAIL` |
| `1` | At least one case reported `vulnerable` or `FAIL`, including baseline/rug-pull and probe failures |
| `2` | Usage error (unknown flag or unknown subcommand) |
| `5` | Internal error |

---

## verity serve

~~~text
verity serve [--transport stdio|sse|http] [--host HOST] [--port PORT] [--unified-only] [--enable-workflow-fsm] [--auth-token TOKEN]
~~~

Exposes the scanner as a long-running process using a transport suitable for MCP clients and agent frameworks.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--transport` | enum | `stdio` | `stdio`, `sse`, or `http` |
| `--host` | string | `127.0.0.1` | Bind host for network transports |
| `--port` | integer | `8765` | Bind port for network transports |
| `--unified-only` | flag | off | Expose only the 5 unified `UNIFIED_TOOL_DEFINITIONS` tools on `tools/list` and `/health` |
| `--auth-token` | string | resolved token | Explicit Bearer token for `http`/`sse` transports; precedence `--auth-token` → `VERITY_MCP_TOKEN` → `VERITY_MCP_AUTH_TOKEN` → `~/.config/verity/mcp_token` (auto-created with `0600` permissions when missing) |
| `--enable-workflow-fsm` | flag | off | Opt-in FSM workflow gatekeeper (off by default): registers the 4 `verity_workflow_*` tools (`verity_workflow_start`, `verity_workflow_submit_step`, `verity_workflow_get_state`, `verity_workflow_reset`) without expanding the default 5/10 tool surface |

### Transport behavior

| Transport | Endpoint | Notes |
| --- | --- | --- |
| `stdio` | stdin/stdout (JSON-RPC 2.0) | Logs go to stderr; stdout carries protocol frames only |
| `sse` | `127.0.0.1:8765` | HTTP/SSE JSON-RPC; requires `Authorization: Bearer <token>` |
| `http` | `127.0.0.1:8765` | HTTP JSON-RPC; requires `Authorization: Bearer <token>` |

### Examples

~~~bash
verity serve --transport stdio
verity serve --transport stdio --unified-only
verity serve --transport stdio --enable-workflow-fsm
verity serve --transport sse
verity serve --transport http --host 127.0.0.1 --port 8765
verity serve --transport http --auth-token "$VERITY_TOKEN"
VERITY_TRANSPORT=stdio verity serve
~~~

### Unified MCP tool behavior

- `verity_security_scan` with `action="full_audit"` runs `DualPathRouter.classify_server(...)` and returns `routing_classification` plus `ReadOnlySafetyGuard`-safe `next_recommended_actions` (`UnknownCapabilityProfiler` plans on Path B).
- `verity_security_scan` with `action="audit_fleet_batch"` (`options["target_endpoints"]`, `options["audit_types"]`, `options["timeout_per_target"]` defaulting to `3.0`) executes concurrent `asyncio` probes across URLs, `host:port`, ports, and port ranges with per-target timeout isolation, returning per-target `status` (`CLEAN`, `VULNERABLE`, `TIMEOUT`, or `UNREACHABLE`) along with fingerprints, vulnerabilities, and OWASP-enriched findings.
- `verity_security_scan` with `action="scan_workstation_bundle"` (`options["sandbox_root"]`, `options["include_standard_paths"]`) performs a recursive single-pass workstation client config scan emitting redacted secrets, `canary_marker` tags, octal `file_permissions`, and `SEC-CONFIG-PERMISSIVE-FILE-MODE` findings.
- `verity_database_guard` exposes `action="validate_role_assignment"` (with `options["role"]`, `options["persona"]`, `options["allowed_role"]`, `options["provider"]` defaulting to `"snowflake"`, and `options["policy_file"]`). Without `verity-pro`, it returns `PRO_FEATURE_REQUIRED` (`"verdict": "PRO_REQUIRED"`); with `[Pro]`, it delegates to `CloudWarehousePolicyEngine` (`src/verity/mcp_library/cloud_guard.py`) to evaluate `.agents/policies.yaml` `cloud_warehouse_governance` glob-based RBAC rules (`snowflake.restricted_roles`, `snowflake.persona_role_grants`, and `databricks.restricted_service_principals`) and return `policy_rule`, `matched_pattern`, `threat`, `persona`, and `violations`.
- `verity_database_oracle`'s unified schema exposes `verify_physical_database` (`[Pro]`; returns `PRO_FEATURE_REQUIRED` without `verity-pro`).
- `verity_remediate_apply` is the fifth unified tool (`[Pro]`-gated; returns `PRO_FEATURE_REQUIRED` without `verity-pro`). It requires `repo_root`, `patch`, `patch_sha256`, and `user_confirmed`, with optional `dry_run`, and is annotated `readOnlyHint: false` and `destructiveHint: true`.
- `verity_remediation_ops`'s unified schema exposes `generate_safe_parameterized_query` honoring `options["dialect"]` (default `"postgres"`, `[Pro]`; returns `PRO_FEATURE_REQUIRED` without `verity-pro`).
- `verity_remediation_ops` also exposes `synthesize_verified_patch` (options: `source_files`, `target_url`, `condition_id`, `exploit_call`, `baseline_call`, `max_attempts`, `provider`, `model`) and `explain_finding_context` (`options["finding"]`, `options["snippet"]`, `options["provider"]`, `options["model"]`). It delegates to Pro's `ExplainTriageAdvisor` via `set_explain_provider` to produce non-normative `AI Triage (non-normative)` triage output without altering deterministic severities or verdicts, and returns `PRO_FEATURE_REQUIRED` when `verity-pro` is absent.

### Exit codes

| Code | Condition |
| --- | --- |
| `0` | Shut down cleanly |
| `2` | Missing or unknown `--transport` |
| `5` | Internal error |

Network transports (`--transport http` / `--transport sse`) require
`Authorization: Bearer <token>` on every HTTP/SSE request. The token is resolved in order:
`--auth-token` → `VERITY_MCP_TOKEN` → `VERITY_MCP_AUTH_TOKEN` → `~/.config/verity/mcp_token`
(auto-created with `0600` permissions if missing). The plain `stdio` transport remains
unauthenticated. Bind network transports to loopback only; do not proxy them to untrusted
networks.

## verity-mcp (Standalone Binary Launcher)

~~~text
verity-mcp [stdio | http [--host HOST] [--port PORT] [--unified-only] | setup [OPTIONS]]
~~~

`verity-mcp` is the standalone [PyApp](https://github.com/ofek/pyapp) console script and binary entrypoint (`verity.entrypoint:main`), published per release as `verity-mcp-darwin-arm64`, `verity-mcp-darwin-amd64`, `verity-mcp-windows-amd64.exe`, and `verity-mcp-linux-amd64` with `SHA256SUMS-binaries.txt`.

| Subcommand | Default / Key Options | Behavior |
| --- | --- | --- |
| `stdio` (or no args) | `PYTHONUNBUFFERED=1` | Dispatches to `verity serve --transport stdio` |
| `http` | `--host 127.0.0.1`, `--port 8000`, `--unified-only` | Dispatches to `verity serve --transport http` |
| `setup` | `--host`, `--port`, `--desktop-dir`, `--skip-desktop-scripts`, plus `verity init` flags | Runs `verity init` and generates Desktop Start/Stop HTTP launcher scripts (`Start-Verity-HTTP.command`, `Stop-Verity-HTTP.command`, `Start-Verity-HTTP.bat`, `Stop-Verity-HTTP.bat`) |

~~~bash
verity-mcp setup
verity-mcp stdio
verity-mcp http --host 127.0.0.1 --port 8000
~~~

## verity view

~~~text
verity view [PATHS ...] [--host HOST] [--port PORT] [--strict-port]
            [--watch | --no-watch] [--read-only] [--strict-auth]
            [--no-open] [--allow-live-scan]
~~~

Starts the loopback web control center and report explorer (default `127.0.0.1:8766`).
Non-loopback `--host` exits `2`. `verity scan --view` and `verity test --view` open results
in the same viewer. See [Local Web Control Center](web-viewer.md) for the full guide.

## verity init

~~~text
verity init [--all-clients] [--workspace] [--non-interactive] [-y | --yes]
            [--register-mcp] [--auto-approve]
~~~

Runs the 5-step onboarding wizard in the current directory, scaffolding
`verity.toml`, `.verityignore`, and `.agents/policies.yaml` idempotently.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--all-clients` | flag | off | Register the `verity` MCP server in every discovered MCP client |
| `--workspace` | flag | off | Only write project-local scaffold files |
| `--non-interactive` | flag | off | Run without prompts (CI mode) |
| `-y`, `--yes` | flag | off | Assume yes to confirmation prompts |
| `--register-mcp` | flag | off | Register the `verity` MCP server in `.vscode/settings.json` via the lossless `JsoncPatcher` |
| `--auto-approve` | flag | off | Automatically approve non-interactive registration |

### Behavior

- `JsoncPatcher` injects the `verity` entry losslessly, preserving `//` and `/* */` comments and key order.
- `AtomicBackupManager` performs a `StdioDiscoveryTransport` pre-flight handshake and rolls `.vscode/settings.json` back byte-for-byte if the probe fails.
- Re-running `verity init` is idempotent and never duplicates keys.

### Examples

~~~bash
verity init
verity init --all-clients --workspace --non-interactive -y --register-mcp --auto-approve
~~~

## verity fix

~~~text
verity fix --config-file PATH [--strategy STRATEGY ...] [--path PATH]
           [--env-file PATH] [--rollback PATH]
           [--write] [--code] [--dry-run | --apply] [--verify] [--output PATH] [--autofix]
           [--finding-file PATH] [--dialect DIALECT] [--target-url URL]
           [--condition-id ID] [--llm-provider PROVIDER] [--llm-model MODEL]
           [--max-attempts INT] [--json]

verity fix --autofix [--path PATH] [--finding-file PATH] [--dialect DIALECT]
           [--target-url URL] [--condition-id ID] [--llm-provider PROVIDER]
           [--llm-model MODEL] [--max-attempts INT] [--write] [--json]
~~~

Remediates an MCP configuration file. Dry-run by default: no files are modified and
plaintext secrets are masked in the preview. Pass `--apply` (or the backwards-compatible
`--write`) to mutate disk; `--dry-run` and `--apply` are mutually exclusive.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--config-file` | path | — | MCP configuration file to remediate (required unless `--autofix` is used) |
| `--strategy` | string (repeatable) | all Free strategies | `pin-versions`, `externalize-secrets`, `harden-config`, `ast-sql`, `ast-guard`, or `remediate-pr` |
| `--path` | path | — | Source path for `[Pro]` AST strategies |
| `--env-file` | path | `.env.verity` | Env file written by `externalize-secrets` (`0o600`); idempotently appended to `.gitignore` |
| `--rollback` | path | — | Restore `--config-file` byte-for-byte from a Verity backup (requires `--config-file`) |
| `--write` | flag | off | Write changes to disk (backwards-compatible spelling; default is dry-run) |
| `--dry-run` | flag | on | Preview remediation without changing files (default; mutually exclusive with `--apply`) |
| `--apply` | flag | off | Apply remediation changes to disk (mutually exclusive with `--dry-run`) |
| `--code` | flag | off | Select the code-level remediation patch path (`[Pro]`; requires `verity-pro`) |
| `--output` | path | stdout | Write the remediation report to this path |
| `--autofix` | flag | off | Synthesize verified autofix patches (`[Pro]`; requires `verity-pro`, returns `PRO_FEATURE_REQUIRED` exit code `2` when absent) |
| `--finding-file` | path | — | Path to a JSON finding payload for `--autofix` |
| `--dialect` | enum | — | SQL dialect for `--autofix` and Pro AST strategies (`postgres`, `mysql`, `sqlite`, `duckdb`, `tsql`, `bigquery`, or `snowflake`) |
| `--target-url` | URL | — | Target MCP endpoint URL for `--autofix` verification |
| `--condition-id` | string | — | Vulnerability condition identifier for `--autofix` |
| `--llm-provider` | string | — | LLM provider for `--autofix` synthesis |
| `--llm-model` | string | — | LLM model for `--autofix` synthesis |
| `--max-attempts` | integer | — | Maximum `--autofix` synthesis attempts |
| `--json` | flag | off | Emit the `--autofix` result as JSON |
| `--verify` | flag | off | Verify applied Pro remediation (requires the `verity-pro` plugin) |

### Free strategies

- `pin-versions` — pins known `npx`/`uvx` scoped package arguments to an explicit version; leaves unknown `@scope/pkg` packages unpinned with an informational note (`UNPINNED (offline: exact safe version unknown): <pkg>`) instead of falling back to a hardcoded version (`AC-84.7`).
- `externalize-secrets` — rewrites plaintext secrets to `${KEY}` references, writes them to a `0o600` env file (`--env-file`, default `.env.verity`), and idempotently appends the path to `.gitignore`.
- `harden-config` — rewrites insecure `http://` endpoint URLs to `https://`.

### Constraints

- `--config-file` is required unless `--autofix` is passed; a missing or unreadable file exits `2`.
- `--write` remains supported as a backwards-compatible alias for `--apply` and creates a persistent timestamped sibling backup (`<config>.verity.bak.<UTC_TIMESTAMP>`, printing `Backup saved to <path>.`) before overwriting the config file.
- `--dry-run` is the default and is mutually exclusive with `--apply` (`exit 2` when both are passed).
- `--code` selects the code-level remediation patch path for source files and follows the same `[Pro]` gating rules as the AST strategies.
- `--rollback <BACKUP>` requires `--config-file <PATH>` (exits `2` if missing, `1` if the backup file is not found) and restores the file byte-for-byte.
- `--strategy ast-sql`, `--strategy ast-guard`, `--strategy remediate-pr`, `--path`, or `--autofix` require `verity-pro`; without it Free fails closed with `PRO_FEATURE_REQUIRED` (exit code `2`). When `verity-pro` is installed, `verity fix --path <file.py> --strategy ast-sql|ast-guard|remediate-pr --dialect <dialect> --write --verify --json` dispatches directly to `verity_pro.remediation_pro` via the `verity.plugins` hook (`_remediation_cli_provider` on `VerityToolDispatcher`), and `--verify` confirms the applied remediation.
- Plaintext secrets are masked in all dry-run previews; dry-run preview is the default unless `--write` is passed (matching upstream `mcp-vulnerabilities >= 1.7.85` `handle_fix()` parity).

### Examples

~~~bash
verity fix --config-file .mcp.json
verity fix --config-file .mcp.json --strategy pin-versions --strategy externalize-secrets --strategy harden-config --write
verity fix --config-file .mcp.json --strategy pin-versions --strategy externalize-secrets --strategy harden-config --env-file .env.verity --write
verity fix --config-file .mcp.json --rollback .mcp.json.verity.bak.20260101T000000Z
verity fix --config-file .mcp.json --strategy ast-sql
verity fix --config-file .mcp.json --autofix
verity fix --path server.py --strategy ast-sql --dialect postgres --write --verify --json
verity fix --autofix --finding-file finding.json --target-url http://127.0.0.1:8000/sse --max-attempts 3 --write --json
~~~

### Exit codes

| Code | Condition |
| --- | --- |
| `0` | Dry-run preview or `--write` completed |
| `2` | Usage error, missing `--config-file`, or gated `[Pro]` strategy (`PRO_FEATURE_REQUIRED`) |

---

## verity drift

~~~text
verity drift snapshot [--baseline PATH] [--sandbox-root PATH] [--format text|json] [--output PATH]

verity drift check [--baseline PATH] [--sandbox-root PATH] [--format text|json|sarif] [--output PATH] [--audit]

verity drift watch [--baseline PATH] [--sandbox-root PATH] [--interval FLOAT] [--max-cycles INT] [--format text|json|jsonl] [--output PATH] [--audit]
~~~

Continuous workstation configuration drift and secret daemon. `verity drift` stores a
redacted baseline snapshot at `~/.verity/drift/baseline.json` with POSIX `0600`
permissions and uses zero-dependency polling instead of filesystem watcher libraries.

### verity drift snapshot

Saves a redacted baseline snapshot of current MCP configs.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--baseline` | path | `~/.verity/drift/baseline.json` | Baseline snapshot path (written with POSIX `0600` permissions) |
| `--sandbox-root` | path | — | Restrict config discovery to this directory |
| `--format` | enum | `text` | `text` or `json` |
| `--output` | path | stdout | Write output to this path |

Exit codes: `0` on success; `1` on error.

### verity drift check

Checks current MCP configs for drift against a baseline.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--baseline` | path | `~/.verity/drift/baseline.json` | Baseline snapshot path |
| `--sandbox-root` | path | — | Restrict config discovery to this directory |
| `--format` | enum | `text` | `text`, `json`, or `sarif` (`sarif` is `[Pro]`) |
| `--output` | path | stdout | Write output to this path |
| `--audit` | flag | off | Include a consolidated audit summary in the report |

Exit codes: `0` when no drift, `2` when drift is detected, `1` on error (for example,
missing baseline). `--format sarif` requires `verity-pro`; when it is absent, Free returns
a `PRO_FEATURE_REQUIRED` JSON payload while preserving the `0`/`2` exit code.

### verity drift watch

Continuously watches MCP configs for drift using zero-dependency polling.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--baseline` | path | `~/.verity/drift/baseline.json` | Baseline snapshot path |
| `--sandbox-root` | path | — | Restrict config discovery to this directory |
| `--interval` | float | `2.0` | Polling interval in seconds |
| `--max-cycles` | integer | — | Stop after this many polling cycles (optional) |
| `--format` | enum | `text` | `text`, `json`, or `jsonl` |
| `--output` | path | stdout | Write output to this path |
| `--audit` | flag | off | Include a consolidated audit summary in each report |

Exit codes: `0` when clean, `2` when drift is detected, `1` on error.

### Examples

~~~bash
verity drift snapshot
verity drift check --format json
verity drift check --baseline ~/.verity/drift/baseline.json --audit --format sarif
verity drift watch --interval 2.0 --max-cycles 3 --format jsonl
~~~

---

## verity doctor

~~~text
verity doctor [--format text|json] [--smoke] [--check-keychain]
~~~

Diagnoses the local workstation: Python and package versions, discovered MCP client
configs, token file permissions, and offline snapshot availability.

### Option table

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--format` | enum | `text` | `text` or `json` |
| `--smoke` | flag | off | Run an opt-in minimal LLM smoke check in an isolated temporary directory |
| `--check-keychain` | flag | off | Opt-in macOS Keychain probe that reports presence without revealing secrets |

### Examples

~~~bash
verity doctor
verity doctor --format json
verity doctor --smoke --check-keychain
~~~

### Exit codes

| Code | Condition |
| --- | --- |
| `0` | All checks passed |
| `1` | One or more checks reported a problem |

---

## verity mcp

~~~text
verity mcp install [--client NAME [NAME ...]] [--scope project|user] [--transport stdio|http]
verity mcp rollback
~~~

Registers or restores the Verity MCP server in client configurations.

### verity mcp install

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `--client` | name... | all discovered clients | Restrict registration to specific MCP clients |
| `--scope` | enum | `project` | `project` (workspace-local config) or `user` (user-level config) |
| `--transport` | enum | `stdio` | `stdio` or `http`; `http` additionally wires the `Authorization: Bearer <token>` header using the resolved MCP token (`VERITY_MCP_TOKEN` → `VERITY_MCP_AUTH_TOKEN` → `~/.config/verity/mcp_token`) |

`verity mcp install` writes a backup before mutating any client config.

### verity mcp rollback

Restores the most recent `verity mcp install` backup for the affected client configs.

### Examples

~~~bash
verity mcp install
verity mcp install --client cursor --scope project --transport stdio
verity mcp install --client cursor --scope user --transport http
verity mcp rollback
~~~

---

## Terminal output conventions

| Stream | Content |
| --- | --- |
| stdout | The report in `terminal`, `json`, `markdown`, `html`, or `sarif` |
| stderr | Progress, warnings, live-probe notices, and errors |

- Progress is suppressed when `--format` is `json`/`sarif`, when `--output` is set, or when stdout is not a TTY.
- Color is disabled when `NO_COLOR` or `VERITY_NO_COLOR` is set, or when stderr is not a TTY.
- Long evidence strings are truncated to 120 columns in `table` mode; `json` and `sarif` are never truncated.
- The footer always reports `duration`, `files`, and `configs` in `scan`, and a `summary` line in `test`.

---

## JSON output

- `schema_version` follows semver. Additive fields do not bump the major version; removals and type changes do.
- `verity scan --format json` and `verity test --format json` always emit the LLM-safe top-level envelope fields `schema_version`, `status`, `exit_code`, and `command_succeeded`; `verity test --format json` wraps probe results under `results[]`.
- On exit `2`, commands emit the structured error envelope (`error.code`, `error.message`, `error.next_action`) with an `ERR_*` code to stdout (or `--output`); diagnostics remain on stderr.
- Field order is not significant; consumers must key by name.
- `fingerprint` is stable across runs for identical rule, location, and evidence; it changes when any of those change.
- Times are milliseconds since the run started; timestamps, when present, are RFC 3339 UTC.
- Errors reported in JSON also set a non-zero exit code; the envelope is still emitted when `--output` is set.

---

## SARIF output

- Single-repo OASIS SARIF 2.1.0 export (`verity scan --format sarif`) runs in Free without `verity-pro`, with exact `physicalLocation.region.startLine` (falling back to `1` when line info is absent) and `artifactLocation.uri`, suitable for GitHub code scanning, Azure DevOps, and DefectDojo.
- Fleet/multi-repo SARIF governance, `verity drift check --format sarif`, and `ComplianceReportEngine.generate_bundle()` (which pairs SARIF 2.1.0 with OSV v1.6.0 records storing `AIVSS` under `database_specific.aivss`) require `verity-pro`.
- `tool.driver.rules` is populated once per distinct finding identifier.
- `results[].partialFingerprints["verity/v1"]` enables deduplication across runs.
- `results[].suppressions[]` records `kind` (`inSource` or `external`) with optional `justification` when present on findings (emitted by both the Free stdlib SARIF exporter and Pro `SarifExporter` / `SarifReportBuilder`).
- Severity mapping is fixed: `critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`.

GitHub Actions upload:

~~~yaml
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: verity.sarif
~~~

---

## CI/CD pipelines

### GitHub Actions

!!! tip "Dedicated CI/CD & GitHub Action Guide"
    For the complete 14-input & 8-output reference tables, Mermaid pipeline architecture, 6 copy-paste workflow recipes (`diff-pr`, `.verity-baseline.json`, air-gapped `offline`, downstream step outputs, SARIF v2.1.0 Code Scanning upload), and companion pre-commit hooks, see [GitHub Action & Pre-Commit Hooks](../ci/github-actions.md).

Use the official composite action [`JMartynov/verity-scan-action@v1`](https://github.com/JMartynov/verity-scan-action) for cached `uv` execution, single-pass JSON/summary generation, and `${{ runner.temp }}/verity/` artifact isolation:

~~~yaml
name: verity
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: JMartynov/verity-scan-action@v1
        with:
          fail-on-severity: HIGH
~~~

Enable brownfield PR-diff mode (`diff-pr: "true"` with `fetch-depth: 0`) or air-gapped scanning (`offline: "true"`):

~~~yaml
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: JMartynov/verity-scan-action@v1
        with:
          diff-pr: "true"
          offline: "true"
          fail-on-severity: HIGH
~~~

- **Inputs & Outputs:** Supports 14 inputs (`path`, `config-file`, `schema-file`, `fail-on-severity`, `offline`, `live-probe`, `explain`, `upload-sarif`, `sarif-category`, `diff-pr`, `version`, `python-version`, `cache`, `extra-packages`) and emits 8 step outputs (`findings-count`, `critical-count`, `high-count`, `has-critical-or-high`, `sarif-file`, `json-file`, `sarif-generated`, `exit-code`). See the [complete inputs and outputs tables](../ci/github-actions.md#complete-action-inputs-reference).
- **SARIF v2.1.0 upload (Free):** `action.yml` emits `%SRCROOT%`-normalized OASIS SARIF v2.1.0 (`sarif-generated=true`) and triggers `github/codeql-action/upload-sarif@v4` without `verity-pro`. Supply `verity-pro` via `extra-packages` for `[Pro]` fleet/multi-repo governance, `verity drift check --format sarif`, and signed multi-framework compliance bundles (with OSV v1.6.0 `AIVSS`).

Direct CLI alternative (`actions/checkout@v5` + `astral-sh/setup-uv@v6`):

~~~yaml
name: verity-cli
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: astral-sh/setup-uv@v6
        with:
          python-version: "3.12"
      - run: uv tool install verity-redteam-core
      - name: Scan (JSON)
        run: |
          verity scan --path . --offline \
            --format json --output verity.json \
            --fail-on-findings
      - name: Payload tests
        run: verity test --demo --format json --output tests.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: verity-reports
          path: |
            verity.json
            tests.json
~~~

Single-repo `--format sarif` works in Free without `verity-pro`. Install `verity-pro` in the job for fleet/multi-repo SARIF governance, PR baseline drift, or signed compliance bundles.

### GitLab CI

~~~yaml
verity:
  image: python:3.12
  before_script:
    - pip install verity-redteam-core
  script:
    - verity scan --path . --offline --format json --output scan.json
    - verity test --demo --format json --output tests.json
  artifacts:
    when: always
    paths:
      - scan.json
      - tests.json
  allow_failure: false
~~~

Emit `scan.sarif` in Free with `--format sarif --output scan.sarif` when GitLab's SAST report ingestion is required (add `verity-pro` for fleet governance or signed compliance bundles).

### pre-commit

Use the official `.pre-commit-hooks.yaml` repository in `.pre-commit-config.yaml` (all hooks default to `--offline` for `<1s` local commits; see the [Pre-Commit Hooks Guide](../ci/github-actions.md#companion-pre-commit-hooks) for hook comparison and daily commands):

~~~yaml
repos:
  - repo: https://github.com/JMartynov/verityredteam-free
    rev: v0.8.15
    hooks:
      - id: verity-scan
      # Optional:
      # - id: verity-scan-configs
      # - id: verity-scan-uvx
~~~

- `verity-scan` — scans staged `.py`, `.json`, and `.yaml` files with `verity scan --offline --fail-on-findings --path` (`language: python`).
- `verity-scan-configs` — audits staged MCP client/workspace configs (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `claude.json`, `claude_desktop_config.json`, `mcp.json`, `librechat.yaml`) via `--config-file`.
- `verity-scan-uvx` — runs `uvx verity-redteam-core scan --offline --fail-on-findings --path .` (`language: system`) with zero pre-commit virtualenv build overhead.

Local hook alternative (if `verity` is already on `PATH`):

~~~yaml
repos:
  - repo: local
    hooks:
      - id: verity-scan
        name: verity scan
        entry: verity scan --offline --fail-on-findings --format terminal
        language: system
        pass_filenames: false
      - id: verity-test
        name: verity test --demo
        entry: verity test --demo
        language: system
        pass_filenames: false
~~~

### Jenkins

~~~groovy
stage('verity') {
    steps {
        sh 'pipx install verity-redteam-core'
        sh 'verity scan --path . --offline --format json --output scan.json --fail-on-findings'
        sh 'verity test --demo --format json --output tests.json'
        archiveArtifacts artifacts: 'scan.json, tests.json', allowEmptyArchive: true
    }
}
~~~

### Gating guidance

- Use `--baseline .verity-baseline.json --fail-on-new` on long-lived brownfield branches to block only regressions, paired with `--fail-on-severity HIGH` when prioritizing high-impact issues.
- Use `--fail-on-findings` without a baseline only on greenfield repositories.
- Always pair `--output` with an artifact upload; exit codes alone discard evidence.
- Keep `--offline` in CI unless the job is explicitly authorized to probe live endpoints.

---

## Troubleshooting

| Symptom | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `no findings, nothing scanned` | `0` | `--path` points at a directory with no configs or Python files | Pass `--config-file` explicitly or correct `--path` |
| `target refused connection` | `1` | `--url` endpoint down or unreachable | Start the service or fix the URL |
| `cannot bind transport` | `4` | Address or port already in use | Stop the other process or choose another `--port` |
| `verity: command not found` in GUI IDE | — | GUI app does not inherit shell `PATH` | Use `/opt/homebrew/bin/verity` (Apple Silicon), `/usr/local/bin/verity` (Intel macOS), `/home/linuxbrew/.linuxbrew/bin/verity` (Linux), or `which verity` |
| Outdated formula after PyPI release | — | Local Homebrew tap metadata is stale | Run `brew update && brew upgrade verity` |
