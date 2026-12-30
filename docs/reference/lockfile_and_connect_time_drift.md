# Lockfile Pinning & Connect-Time Drift Verification

**Verity RedTeam Free** delegates MCP structural canonicalization and integrity pinning to `mcp-fingerprints>=1.6.0` (TASK-107 / TASK-108) and runtime threat linting, proxy/probe lockfile enforcement, HTTP/SSE gateway proxying, and fail-closed Sigstore attestation checks to `mcp-vulnerabilities>=1.8.6`. Together, canonicalizer `2.0.0`, the cross-OS two-level `.mcp.lock.json` format, and connect-time probe verification detect silent tool-schema mutations, tool-poisoning description edits, stealth Unicode / UTS #39 homoglyph spoofing, truncation attacks, and host-config drift before an IDE agent trusts a server's `tools/list` response.

---

## 1. Canonicalizer v2.0.0: Structural vs. Prose Hashing

In `mcp_fingerprints.canonicalizer` (re-exported by `verity.fingerprint.canonicalizer`), canonicalizer `2.0.0` splits every MCP tool definition into two independent SHA-256 digests so auditors can distinguish **structural contract changes** from **prose/annotation rug pulls**:

| Digest | Helper | Inputs Included | Inputs Excluded | Drift Classification |
| --- | --- | --- | --- | --- |
| `canonical_hash` | `extract_tool_signature()` / `extract_structural_schema()` | `name`, structural `inputSchema`, structural `outputSchema` (`type`, sorted `properties`, sorted `required`, sorted `anyOf`/`oneOf`/`allOf` branches, `$defs`, `items`, `additionalProperties`) | `description`, `title`, `examples`, `$comment`, JSON key order, whitespace | `schema_drift_tools` |
| `description_hash` | `collect_instruction_surface()` / `normalize_instruction_text()` | Top-level `description`, `title`, schema-node prose (`description`, `title`, `examples`), and MCP security `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), preserving stealth Unicode codepoints | Structural JSON Schema types and constraints | `description_drift_tools` |
| `skeleton_hash` | `skeletonize_instruction_text()` | Stealth-stripped, `NFKC` + UTS #39 confusable-folded (`_CONFUSABLES`) prose skeleton | Stealth Unicode (`STEALTH_UNICODE_RE`), structural JSON Schema | Homoglyph / invisible-char spoofing comparison |
| `instruction_content_hash` | `collect_instruction_surface()` | Sorted `canonicalize_json(value)` fragments across the instruction surface (path-independent) | Surface field/key locations and structural JSON Schema | `PURE_RELOCATION` classification |

### Why Split the Digests?

1. **Deterministic structural matching (`canonical_hash`)**: Reordering JSON keys, formatting whitespace, or rewording parameter help text never changes `canonical_hash`. A change in `canonical_hash` means parameters, types, required fields, or output schemas actually changed.
2. **Stealth-preserving rug-pull sensitivity (`description_hash`, `skeleton_hash`, `stealth_codepoints`)**: Attackers often keep the JSON Schema identical while editing a tool's `description`, flipping `destructiveHint`/`readOnlyHint`, or smuggling invisible Unicode/BiDi characters (`\u00ad`, `\u200b`–`\u200f`, `\u202a`–`\u202e`, `\u2060`–`\u206f`, `\ufeff`, `\ufe00`–`\ufe0f`, `U+E0000`–`U+E007F`, `U+E0100`–`U+E01EF`). In `mcp-fingerprints>=1.6.0`, `normalize_instruction_text()` applies Unicode `NFC`, Markdown reference-link/emphasis normalization, and whitespace collapsing while **preserving** stealth codepoints so any stealth insertion immediately breaks `description_hash`. In parallel, `skeleton_hash` strips `STEALTH_UNICODE_RE` and folds UTS #39 confusables (`NFKC` + `_CONFUSABLES`), while `stealth_codepoints` records any detected stealth codepoints (e.g., `("U+200B", "U+202E")`) on `ToolContractSignature`.
3. **Path-independent relocation tracking (`instruction_content_hash`)**: `instruction_content_hash` hashes sorted instruction-surface values independent of field paths so `verify_tools_against_lockfile()` can distinguish content-preserving `PURE_RELOCATION` moves from prose mutations.
4. **Legacy canonicalizer detection**: Contracts pinned under `LEGACY_CANONICALIZER_VERSION` (`"1.x"`) are never silently equated to `"2.0.0"`. A mismatch between `contract.canonicalizer_version` and `CANONICALIZER_VERSION` (`"2.0.0"`) immediately produces `DRIFT_DETECTED` with a `canonicalizer_version mismatch` detail.

At the server level, `compute_toolset_canonical_hash()` and `compute_toolset_description_hash()` aggregate all observed tools into `toolset_canonical_hash` and `toolset_description_hash`.

---

## 2. Two-Level Cross-OS `.mcp.lock.json` Schema (`1.0.0`)

`mcp_fingerprints.lockfile` defines `LOCKFILE_SCHEMA_VERSION = "1.0.0"` using a two-level model that separates **portable server contracts** from **workstation-specific host bindings**:

### Level 1: `contracts` (`LockedServerContract`)

Portable across developer machines and CI runners:

- `server_key`: Canonical identifier such as `<ecosystem>:<package_name>@<version>` (or package/server name fallback).
- `package_name` and `version`: Upstream package coordinates.
- `toolset_canonical_hash` and `toolset_description_hash`: Whole-server digests under `canonicalizer_version = "2.0.0"`.
- `env_keys`: Sorted environment variable **key names only** via `redact_env_keys()` (secret values are never persisted in lockfiles).
- `tools`: Per-tool `LockedToolRecord` entries containing `name`, `canonical_hash`, `description_hash`, `description_length`, `canonicalizer_version`, `skeleton_hash`, `instruction_content_hash`, and capped `instruction_surface`.
- `sigstore_identity` and `sigstore_issuer`: Optional Sigstore verification coordinates.

### Level 2: `host_bindings` (`HostBinding`)

Workstation-local mappings keyed by `compute_binding_key(client_id, scope, project_id, server_name)`:

- Records `client_id`, `scope`, `project_id`, `server_name`, `server_key`, and `config_path`.
- `normalize_host_path()` canonicalizes filesystem paths across macOS, Linux, Windows drive letters (`C:\...` → `c:/...`), and WSL2 mounts (`/mnt/c/...` → `c:/...`) so lockfile comparisons remain consistent across mixed-OS teams.

```json
{
  "schema_version": "1.0.0",
  "trust_tier": "untrusted",
  "contracts": {
    "npm:@example/mcp-notes@1.2.0": {
      "server_key": "npm:@example/mcp-notes@1.2.0",
      "package_name": "@example/mcp-notes",
      "version": "1.2.0",
      "canonicalizer_version": "2.0.0",
      "toolset_canonical_hash": "sha256:...",
      "toolset_description_hash": "sha256:...",
      "env_keys": ["NOTES_API_TOKEN"],
      "tools": {
        "read_note": {
          "name": "read_note",
          "canonical_hash": "sha256:...",
          "description_hash": "sha256:...",
          "description_length": 48,
          "canonicalizer_version": "2.0.0"
        }
      }
    }
  },
  "host_bindings": {}
}
```

---

## 3. Cross-OS Lockfile Precedence & Trust Tiers

`resolve_lockfile_path(explicit_path=None, workspace_dir=None)` resolves the active lockfile using deterministic trust-tier precedence (`cli > mdm > user > workspace_unprotected > none`):

| Priority | Trust Tier | Location / Resolution Rule | Intended Owner |
| --- | --- | --- | --- |
| 1 | `cli` | Explicit `explicit_path` (`--lockfile`) | Operator / CI pipeline |
| 2 | `mdm` | macOS: `/Library/Application Support/MCP-Security/mcp.lock.json`<br>Windows: `%PROGRAMDATA%\MCP-Security\mcp.lock.json`<br>Linux: `/etc/mcp-security/mcp.lock.json` | Enterprise MDM / IT |
| 3 | `user` | `$XDG_CONFIG_HOME/mcp-security/mcp.lock.json`, fallback `~/.mcp-security/mcp.lock.json` | Local workstation user |
| 4 | `workspace_unprotected` | `<workspace_dir>/.mcp.lock.json` (must resolve inside `workspace_dir`) | Repository / workspace |
| 5 | `none` | No lockfile present | Unpinned environment |

```mermaid
flowchart LR
  CLI["1. CLI (--lockfile)"] -->|missing| MDM["2. MDM System Policy"]
  MDM -->|missing| USER["3. User Config (~/.mcp-security/mcp.lock.json)"]
  USER -->|missing| WS["4. Workspace (.mcp.lock.json)"]
  WS -->|missing| NONE["5. None (UNPINNED)"]
```

Enterprise MDM and per-user lockfiles outrank repository-local `.mcp.lock.json` files so an untrusted repository cannot weaken a developer's or organization's pinned policy by shipping a permissive workspace lockfile. Workspace resolution also enforces `ws.resolve().is_relative_to(ws_base.resolve())` to reject symlink escapes outside the workspace root.

---

## 4. Connect-Time Drift Verification

During live `stdio` probing (`McpStdioProber` in `mcp_fingerprints.prober`), the prober computes live digests on the `tools/list` payload and verifies them against the resolved `LockfileDocument` before surfacing `ProbeReport`:

1. **Contract lookup**: Matches `server_key` if explicitly supplied, otherwise checks candidates in order (`match_result.purl`, `package_name`, `package_name@matched_version`, `server_name_hint`) against `doc.contracts`.
2. **Toolset & per-tool diffing (`verify_tools_against_lockfile`)**:
   - Detects added or removed tools (`tool added`, `tool removed`).
   - Compares per-tool `canonical_hash` (`schema_drift_tools`) and `description_hash` (`description_drift_tools`).
   - Verifies whole-toolset `toolset_canonical_hash` and `toolset_description_hash`.
3. **Description truncation screening & client budgets (`check_description_bounds`, `CLIENT_TRUNCATION_LIMITS`, `rendered_fragments`)**:
   - Flags non-empty tool descriptions shorter than `min_truncation` (`16` characters) as `truncation_warnings`, while exempting tools whose locked `LockedToolRecord.description_length` was already legitimately shorter than `16`.
   - `verify_tools_against_lockfile()` captures deterministic per-fragment surface strings in `LockfileVerificationResult.rendered_fragments` and enforces `CLIENT_TRUNCATION_LIMITS` (`claude_desktop`: `2048`, `cursor`: `2048`, `vscode_copilot`: `4096`, `default`: `2048`) via `max_description_length=2048` per fragment and `total_max_chars=4096` aggregate across all `rendered_fragments`. Exceeding either budget fails closed with `TRUNCATION_EXCEEDED`.
4. **Instruction-diff & pure relocation classification (`PURE_RELOCATION`)**:
   - When `canonical_hash` is unchanged and `description_hash` changed, matching `instruction_content_hash` classifies the change as `PURE_RELOCATION` (or `VERIFIED` when `allow_pure_moves=True` / `--allow-pure-moves`), and emits a deterministic `unified_diff` + `diff_digest` (`sha256:...`).
5. **Structured outcomes on `ProbeReport`**:
   - `lockfile_status`: `"VERIFIED"`, `"DRIFT_DETECTED"`, `"PURE_RELOCATION"`, `"TRUNCATION_EXCEEDED"`, `"UNPINNED"`, or `"LOCKFILE_ERROR"`.
   - `lockfile_trust_tier`: `"cli"`, `"mdm"`, `"user"`, `"workspace_unprotected"`, or `None`.
   - `lockfile_drift_details`: Human-readable drift explanations (hash transitions, added/removed tools, truncation budget violations, canonicalizer version mismatches, or load errors).
   - `truncation_warnings`: Any suspiciously truncated or over-budget tool descriptions.

### Connect-Time Verification Status Matrix

| `lockfile_status` | Trigger Condition | `lockfile_drift_details` Content | Recommended Action |
| --- | --- | --- | --- |
| `VERIFIED` | Matched contract has `canonicalizer_version == "2.0.0"` and all tool/toolset digests match (or pure move with `--allow-pure-moves`) | Empty (`[]`) | Safe to proceed under pinned trust tier |
| `PURE_RELOCATION` | `canonical_hash` and `instruction_content_hash` match, `description_hash` changed (prose moved across paths), and `--allow-pure-moves` is off | `description_hash drift` (with `pure_relocations` recorded) | Inspect `unified_diff` or allow with `--allow-pure-moves` |
| `TRUNCATION_EXCEEDED` | Any `rendered_fragments` entry exceeds `max_description_length` (`2048`) or aggregate length exceeds `total_max_chars` (`4096`) | Fragment/aggregate length violation details | Block tool execution (fail-closed precedence over drift/relocation) |
| `DRIFT_DETECTED` | Tool added/removed, `canonical_hash` or `description_hash` changed, or `canonicalizer_version` mismatch | Per-tool and toolset diff entries (`canonical_hash drift`, `description_hash drift`, `tool added`, `tool removed`) | Block tool execution and inspect diff before re-pinning |
| `UNPINNED` | Active lockfile loaded, but no `LockedServerContract` matched `server_key`, `purl`, `package_name`, or `server_name_hint` | Empty (`[]`) | Pin the server contract in `.mcp.lock.json` or MDM/user lockfile |
| `LOCKFILE_ERROR` | Explicit `--lockfile` path missing or resolved lockfile failed JSON parsing | `"Lockfile not found: ..."` or `"Failed to load lockfile ..."` | Fix lockfile path or syntax before trusting the session |

### Cross-OS Path Normalization (`normalize_host_path`)

Level 2 `HostBinding` entries pass every `config_path` through `normalize_host_path()` so lockfiles remain comparable across macOS, Linux, Windows, and WSL2 workstations:

| Input Host Path | Normalized `config_path` |
| --- | --- |
| `C:\Users\alice\.cursor\mcp.json` | `c:/Users/alice/.cursor/mcp.json` |
| `/mnt/c/Users/alice/.cursor/mcp.json` | `c:/Users/alice/.cursor/mcp.json` |
| `/Users/alice/.cursor//mcp.json` | `/Users/alice/.cursor/mcp.json` |

### Programmatic Verification in Python

```python
from mcp_fingerprints.lockfile import (
    LockfileDocument,
    resolve_lockfile_path,
    verify_tools_against_lockfile,
)
from verity.fingerprint.canonicalizer import compute_toolset_canonical_hash

lockfile_path, trust_tier = resolve_lockfile_path(workspace_dir=".")
if lockfile_path is not None:
    doc = LockfileDocument.load(lockfile_path)
    contract = doc.contracts.get("npm:@example/mcp-notes@1.2.0")
    if contract is not None:
        observed_tools = [
            {
                "name": "read_note",
                "description": "Read a single note by ID.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            }
        ]
        result = verify_tools_against_lockfile(contract, observed_tools)
        print(trust_tier, result.status, result.schema_drift_tools, result.description_drift_tools)
        print("toolset canonical:", compute_toolset_canonical_hash(observed_tools))
```

### Generating and Verifying Lockfiles with `mcp-fingerprints`

When `mcp-fingerprints>=1.6.0` is installed alongside Verity, operators can generate, review, and enforce lockfiles directly:

```bash
# Create or update .mcp.lock.json (strict description lint by default; pass --allow-lint-warnings to override)
uv run mcp-fingerprints lock --lockfile .mcp.lock.json --input-file servers.json --max-description-length 2048

# Accept an instruction-surface-only diff whose unified diff digest matches (rejects schema drift or truncation)
uv run mcp-fingerprints lock --lockfile .mcp.lock.json --input-file servers.json --accept-diff sha256:...

# Write or merge discovered/probed server contracts into .mcp.lock.json
uv run mcp-fingerprints discover --write-lockfile .mcp.lock.json

# Verify current servers against a pinned lockfile and fail CI on drift/truncation/relocation (exit 2)
uv run mcp-fingerprints discover --lockfile .mcp.lock.json --fail-on-drift

# Allow pure instruction relocations (PURE_RELOCATION -> VERIFIED) with an explicit truncation cap
uv run mcp-fingerprints lock --lockfile .mcp.lock.json --input-file servers.json --allow-pure-moves --max-description-length 2048
uv run mcp-fingerprints probe --lockfile .mcp.lock.json --fail-on-drift --allow-pure-moves --max-description-length 2048 -- npx my-mcp-server
```

---

## 5. Runtime Guardrails & Attestation (`mcp-vulnerabilities >= 1.8.6` / `>= 1.9.0`)

Alongside `mcp-fingerprints>=1.6.0`, `mcp-vulnerabilities>=1.8.6` extends static catalog linting, proxy/probe lockfile enforcement, Streamable HTTP/SSE runtime enforcement, and remote attestation verification:

- **Import-time & connect-time `ThreatEngine` lint gates (`IMPORT_LINT_REJECTED`)**: `mcp_vulnerabilities.catalog`, `PassportBuilder`, `ProxyPolicyEngine`, and `probe` enforce rejection of un-allowlisted `HIGH`/`CRITICAL` description lint findings with `IMPORT_LINT_REJECTED` (overridable via `--allow-lint-warnings` and `--lint-allowlist`).
- **Outside-tree lockfile enforcement (`WORKSPACE_LOCKFILE_REJECTED`)**: `ProxyPolicyEngine` rejects `workspace_unprotected` or workspace-contained lockfiles when `enforce_lockfile=True` (`WORKSPACE_LOCKFILE_REJECTED` / `UNTRUSTED_LOCKFILE_LOCATION`), emitting `WORKSPACE_LOCKFILE_UNPROTECTED` warnings when enforcement is disabled.
- **Truncation receipts, `diff_digest`, and `--allow-pure-moves`**: `ProxyPolicyEngine` and the `proxy` CLI gate `truncation_violations` with `TRUNCATION_BOUND_EXCEEDED` and `rendered_fragments` receipts, attach `unified_diff` and `diff_digest` to drift events, and support `--allow-pure-moves` (`PURE_RELOCATION_ALLOWED` vs. `DESCRIPTION_TAMPERING`).
- **`McpHttpProxy` HTTP/SSE gateway (`--http-listen` / `--target-url`)**: `McpHttpProxy` (`mcp_vulnerabilities.proxy.http_proxy`) exposes an inline HTTP/SSE gateway via `--http-listen` and `--target-url` to enforce lockfile contracts and runtime guardrails on remote Streamable HTTP and SSE MCP servers.
- **`HttpSseTransport` `notifications/tools/list_changed` handling**: `HttpSseTransport` parses SSE event frames and intercepts `notifications/tools/list_changed` notifications so runtime tool-surface mutations trigger re-verification rather than slipping past connect-time checks.
- **`NetworkMCPScanner` HTTPS/SSE & fail-closed Sigstore verification**: `NetworkMCPScanner` supports HTTPS/TLS and SSE response extraction and fetches `/.well-known/mcp-attestation.json` for fail-closed Sigstore bundle verification when `--require-sigstore` is enabled.

### Online Proxy Vulnerability Checking (`mcp-vulnerabilities >= 1.9.1`, Issue #114)

**Prerequisite:** `mcp-vulnerabilities >= 1.9.1` (which bundles the `mcp-vuln proxy` online OSV checker).

`mcp-vuln proxy` adds online OSV vulnerability checking to the stdio and HTTP/SSE proxy paths:

- **Trigger points**: the proxy queries the OSV vulnerability database on `initialize` and again whenever `tools/list` or `notifications/tools/list_changed` updates the advertised tool surface.
- **Severity and EPSS thresholds**: `tools/call` is blocked on vulnerable servers with `VULNERABLE_SERVER_BLOCKED` under configurable `--min-severity [LOW|MEDIUM|HIGH|CRITICAL]` and `--min-epss <float>` thresholds.
- **Malicious advisories**: `MAL-*` malicious advisories are blocked **unconditionally** with `MALICIOUS_SERVER_BLOCKED`, regardless of severity or EPSS thresholds — including under `--mode audit`.
- **CISA KEV**: advisories listed in the CISA Known Exploited Vulnerabilities catalog always block, regardless of `--min-severity` / `--min-epss`.
- **Offline fallback**: when remote vulnerability lookups are unavailable, the proxy falls back to the bundled/offline `vulnerabilities.json.gz` feed without crashing.

#### Runnable stdio CLI example

Wrap any stdio MCP server with the proxy; the `--` separator separates proxy flags from the target server command:

```bash
mcp-vuln proxy \
  --package @modelcontextprotocol/server-filesystem \
  --min-severity HIGH \
  --min-epss 0.1 \
  --audit-log /tmp/mcp-vuln-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
```

#### HTTP/SSE reverse proxy example

Front a remote Streamable HTTP / SSE MCP server behind the proxy with `--http-listen` / `--target-url`:

```bash
mcp-vuln proxy \
  --package <package> \
  --http-listen 127.0.0.1:8080 \
  --target-url http://127.0.0.1:3000/mcp \
  --audit-log /tmp/mcp-vuln-audit.jsonl
```

Point IDE clients at `http://127.0.0.1:8080` instead of the upstream URL so every `tools/list` and `tools/call` is screened in flight.

#### Copy-pasteable IDE `mcpServers` wrapper (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcp-vuln",
      "args": [
        "proxy",
        "--package", "@modelcontextprotocol/server-filesystem",
        "--min-severity", "HIGH",
        "--min-epss", "0.1",
        "--audit-log", "/tmp/mcp-vuln-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/dir"
      ]
    }
  }
}
```

#### Defaults, blocking behavior & logging

| Option / behavior | Default | Notes |
| --- | --- | --- |
| `--min-severity` | `None` (blocks `HIGH` and `CRITICAL`) | Accepts `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |
| `--min-epss` | `0.0` | EPSS score floor (`0.0`–`1.0`). |
| CISA KEV advisories | Always block | Not overridable by thresholds. |
| `MAL-*` malicious advisories | Always block | Unconditional, even under `--mode audit`. |
| Blocked `tools/call` response | JSON-RPC `-32001` error | Message carries `VULNERABLE_SERVER_BLOCKED` or `MALICIOUS_SERVER_BLOCKED`. |
| `--audit-log <path>` | Disabled | Appends structured `AuditEvent` JSONL records per decision. |
| Offline fallback | `vulnerabilities.json.gz` | Used when remote OSV lookups are unavailable. |

Three tool choices cover complementary phases of the workflow:

- **`verity scan`** — **static** workstation/CI audit of configs, schemas, and source (no runtime process).
- **`verity serve`** — **IDE security co-pilot** exposing Verity's scanning/guard/remediation tools to the agent itself.
- **`mcp-vuln proxy`** — **runtime enforcement** wrapping third-party, unpinned, or unpatched servers so `initialize` / `tools/list` / `tools/call` are gated by live OSV + KEV + malEPSS checks.

For workspace-wide static discovery, AST scanning, and inventory baseline gating in Verity itself, see the [CLI Reference](../cli/reference.md) and [MCP Server & IDEs](../mcp/server-and-ides.md).
