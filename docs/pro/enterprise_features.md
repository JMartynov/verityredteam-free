# Verity Pro Enterprise Features

Verity RedTeam Free is Apache-2.0 licensed and covers the Tier 1 and Tier 2
customer core: multi-dialect SQL AST guarding, MCP config discovery, static
metadata screening, Python AST source review, OSV correlation, and the
agent-native MCP server.

Verity RedTeam Pro is the commercial edition. It adds cloud warehouse and
NoSQL guards, fleet/multi-repo SARIF governance (PR baseline drift via
`partialFingerprints` / `suppressions[]` and signed compliance audit bundles),
an extended `verity_remediation_ops` action set, closed-loop worktree autofix,
and multi-turn Socratic red-teaming.

## Overview

Pro is installed as the `verity-pro` package alongside the Free engine. It
does not fork the Free analysis core, so rule IDs, evidence shapes, severity
thresholds, and exit-code semantics stay identical between editions. Pro only
adds capabilities that Free does not implement.

Every Pro capability is reachable from three entry points:

- **Python library** — guards in `verity.mcp_library` and reporting helpers.
- **CLI** — extra output formats and compliance bundles on existing commands.
- **Agent-native MCP server** — additional actions dispatched by `verity serve`.

| Capability | Package | Primary entry point |
| --- | --- | --- |
| Cloud warehouse guard | `verity-pro` | `SnowflakeSecurityGuard` |
| NoSQL filter guard | `verity-pro` | `FilterSecurityGuard` |
| Volume policy guard | `verity-pro` | `VolumePolicyGuard` |
| Fleet SARIF governance & signed compliance bundles | `verity-pro` | `verity-lite` fleet/drift audit commands |
| Extended remediation actions | `verity-pro` | `verity_remediation_ops` |
| Multi-turn Socratic red-teaming | `verity-pro` | `DiscoverySessionRunner` |

Pro capabilities fail closed. When the Free engine is asked for a Pro-only
capability it returns a structured `PRO_FEATURE_REQUIRED` error instead of
approximating the check. The full contract is documented in the final section.

```mermaid
flowchart LR
    FREE[Verity Free engine] --> LAYER[Verity Pro capability layer]
    LAYER --> DB[Cloud and NoSQL guards]
    LAYER --> SARIF[Fleet SARIF governance and signed bundles]
    LAYER --> ACT[Extended MCP actions]
    LAYER --> RT[Multi-turn Socratic red-team]
```

## Free vs. Pro Feature Comparison

The matrix maps each customer-facing domain to Free and Pro behaviour. Every
Pro cell carries the `[Pro]` badge, and the Free column records exactly what an
Apache-2.0 installation can do today.

| Capability Domain | Verity RedTeam Free (Apache-2.0) | Verity RedTeam Pro (Commercial) |
| --- | --- | --- |
| Database AST Guarding | `SqlSecurityGuard` with seven SQL dialects | [Pro] Cloud warehouse and NoSQL suite (`SnowflakeSecurityGuard`, `FilterSecurityGuard`, `VolumePolicyGuard`) |
| Reporting & CI/CD Formats | `--format terminal`, `--format json`, `--format markdown`, `--format html` (`verity test` supports these four formats), plus single-repo OASIS SARIF v2.1.0 export (`verity scan . --format sarif`, web viewer export, `action.yml`) including `partialFingerprints` and `suppressions[]` | [Pro] Fleet/multi-repo governance, `verity drift check --format sarif`, and signed multi-framework compliance audit bundles (with OSV v1.6.0 `AIVSS`) |
| Agent-Native MCP Server (verity serve) | Base four tools (`verity_security_scan`, `verity_database_guard`, `verity_database_oracle`, `verity_remediation_ops`) | [Pro] Unlocks `validate_role_assignment`, `validate_snowflake_query`, `validate_nosql_filter`, `enforce_volume_policy`, `export_sarif`, `generate_guard_patch`, `generate_wrapper_config`, `generate_safe_parameterized_query`, `check_canary_proof`, `synthesize_verified_patch`, `explain_finding_context` |
| Adversarial Verification & Red-Teaming | Four zero-Docker `--demo` targets with single-turn probes | [Pro] Adaptive N-turn Socratic red-teaming (`verity-lite discovery --max-turns 1..6`, `DiscoverySessionRunner`, `SocraticTurnProposal` + `PolicyGatekeeper` + `DatabaseVerificationOracle` early convergence), pure-stdlib `ollama` & `deepseek` providers, real stdio `tools/call` `meta-audit` (`AgenticAuditSessionRunner`), indirect prompt injection harness (`IndirectInjectionHarness`), and stackable payload converters (`PayloadConverterChain`) |

Badges are load-bearing. A `[Pro]` row never degrades quietly into a weaker
check: the Free engine answers with `PRO_FEATURE_REQUIRED` and exit code 2 so
that a CI gate cannot mistake a missing capability for a clean scan.

## Database Guards

Model-generated queries are the highest-impact MCP surface. An assistant that
can build SQL, filter documents, or page through results can also escape a
tenant, read a stage, or exfiltrate a warehouse. Free ships
`SqlSecurityGuard`, which parses statement text for seven dialects. Pro adds
three guards that understand the surrounding session: role, filter document,
and response volume.

### SnowflakeSecurityGuard

**Threat and purpose.** A warehouse role that is taken over — or simply minted
by an over-broad credential — can switch session roles, exfiltrate data via
`GET`/`PUT` or `COPY INTO @attacker_stage`, invoke `SYSTEM$*` or `INFER_SCHEMA`
administrative functions, cross database share boundaries, or time-travel via
`AT`/`BEFORE` clauses to recover deleted data. `SnowflakeSecurityGuard` parses
queries with `sqlglot` (`read="snowflake"`) AST inspection — allowing benign
single trailing semicolons and reserved words inside string literals while
blocking dangerous AST nodes — and enforces configurable allowlists loaded from
`.agents/policies.yaml` or `VERITY_SNOWFLAKE_POLICIES` via
`load_snowflake_policies()`.

**Free vs. Pro delta.** Free `SqlSecurityGuard` parses Snowflake SQL for
injection and unbounded reads but has no notion of session role, stage
allowlists, `SYSTEM$*`/`INFER_SCHEMA` blocking, database share boundaries, or
Time Travel AST offsets. Those checks exist only in `SnowflakeSecurityGuard`,
which is Pro-only.

```python
from verity.mcp_library.snowflake_guard import SnowflakeSecurityGuard, load_snowflake_policies

policies = load_snowflake_policies()  # reads VERITY_SNOWFLAKE_POLICIES or .agents/policies.yaml
guard = SnowflakeSecurityGuard(
    allowed_stages=policies.allowed_stages or ("@TRUSTED",),
    restricted_databases=policies.restricted_databases or ("HR_PAYROLL_DB",),
    allowed_databases=policies.allowed_databases or ("ANALYTICS_DB",),
)
guard.validate_session_role(role="ANALYST_READ_ROLE")
guard.validate_query(sql="SELECT id, total FROM orders WHERE tenant_id = :1;")
guard.validate_stage_path(path="@TRUSTED/orders/")
guard.validate_share_boundary("ANALYTICS_DB")
guard.validate_time_travel(clause="AT(OFFSET => -3600)")
```

```bash
verity test --sql "SELECT * FROM orders AT(OFFSET => -86400)" --dialect snowflake
```

```mermaid
flowchart TD
    REQ[Agent warehouse request] --> ROLE{Role allowed}
    ROLE -- no --> DENY[Deny with evidence]
    ROLE -- yes --> SQL{Statement safe}
    SQL -- no --> DENY
    SQL -- yes --> STAGE{Stage path allowed}
    STAGE -- no --> DENY
    STAGE -- yes --> TT{Time travel allowed}
    TT -- no --> DENY
    TT -- yes --> EXEC[Execute statement]
```

### FilterSecurityGuard

**Threat and purpose.** An agent that passes a caller-supplied filter document
to MongoDB can inject operators such as `$ne`, `$where`, or `$gt`, exceed safe
nesting bounds, or forge `tenant_id` to widen a single-tenant read into a
cross-tenant dump. `FilterSecurityGuard` supports both **schema-less universal
mode** (`allowed_fields=None`, no implicit default allowlist — blocking
`$`-prefixed operators with `NOSQL_OPERATOR_BLOCKED` and nesting deeper than
`max_depth=3` with `FILTER_DEPTH_EXCEEDED` while always binding `tenant_id`) and
**explicit allowlist mode** (`allowed_fields={"customer_id", "status", "invoice_id"}`,
blocking unknown keys with `FIELD_NOT_ALLOWED`).

**Free vs. Pro delta.** Free ships no NoSQL parser: SQL AST guarding covers SQL
dialects only, and `verity_database_guard(action="validate_nosql_filter")`
fails closed with `PRO_FEATURE_REQUIRED` in Free before importing any guard
module. Dual-mode NoSQL filter inspection and tenant binding are Pro-only.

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
    DOC[Caller filter document] --> MCP[verity_database_guard]
    MCP --> PARSE[FilterSecurityGuard]
    PARSE --> OPS{Operator and depth safe}
    OPS -- no --> REJECT[NOSQL_OPERATOR_BLOCKED or FILTER_DEPTH_EXCEEDED]
    OPS -- yes --> FIELDS{Schema-less or allowlisted}
    FIELDS -- no --> REJECT_F[FIELD_NOT_ALLOWED]
    FIELDS -- yes --> TENANT[Bind session tenant]
    TENANT --> RUN[Return sanitized_filter]
```

### VolumePolicyGuard

**Threat and purpose.** A single unbounded read can stream an entire table into
a model context, blowing out token budgets and moving data the agent was never
meant to see. `VolumePolicyGuard` clamps `requested_limit` to
`1..VolumePolicyGuard.MAX_ALLOWED_LIMIT` (`50`), enforces a 16 KB
(`MAX_PAYLOAD_BYTES = 16384`) byte budget via `truncate_payload`, and emits a
tamper-evident `sha256:...` digest via `compute_evidence_hash` (exposed on
`verity_database_guard(action="enforce_volume_policy")` with `record_count`,
`truncated`, and `payload_sha256`).

**Free vs. Pro delta.** Free reports unbounded reads as findings and gates
`verity_database_guard(action="enforce_volume_policy")` with
`PRO_FEATURE_REQUIRED` (returning no records and keeping the MCP server live).
Limit clamping, payload truncation, and evidence hashing are Pro-only.

```python
from verity.mcp_library.volume import VolumePolicyGuard

guard = VolumePolicyGuard()
allowed_rows = guard.clamp_limit(requested_limit=50000)  # clamped to 1..50
records, truncated = guard.truncate_payload(records=[{"id": 1}, {"id": 2}])  # 16 KB cap
evidence_hash = guard.compute_evidence_hash(records=records)  # "sha256:..."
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
    LIMIT --> SIZE{Payload within 16 KB cap}
    SIZE -- no --> TRUNC[truncate_payload]
    SIZE -- yes --> HASH[compute_evidence_hash sha256:...]
    TRUNC --> HASH
    HASH --> OUT[Return record_count, truncated, payload_sha256]
```

## Compliance & SARIF Reporting

Compliance teams need findings in the format their code-scanning dashboard
already ingests. Free prints JSON, Markdown, HTML, terminal summaries (`verity test`
supports `terminal`, `json`, `markdown`, and `html`), and writes single-repo
OASIS SARIF v2.1.0 (`verity scan . --format sarif`, `verity view` export,
`action.yml` `upload-sarif`), including `partialFingerprints` and `suppressions[]`
when present. Pro adds fleet/multi-repo governance, `verity drift check --format sarif`,
and signed multi-framework compliance audit bundles (with OSV v1.6.0 `AIVSS`) that
map the same evidence onto external control sets.

### OASIS SARIF v2.1.0 & Compliance Bundles

**Threat and purpose.** Security review stalls when MCP findings live only in a
terminal scrollback. An attacker benefits from every finding that never reaches
a tracked dashboard. The exporter turns each finding into a stable SARIF result
with rule metadata, locations, and remediation text so it can be uploaded,
deduplicated, and triaged.

**Free vs. Pro delta.** Free `verity scan . --format sarif`, `verity view` single-run
export, and `action.yml` `upload-sarif` (`verity test` supports `terminal|json|markdown|html`)
emit OASIS SARIF v2.1.0 with `version: "2.1.0"`, `$schema`,
`runs[0].tool.driver.version == verity.__version__`, exact
`physicalLocation.region.startLine` (falling back to `startLine: 1` when line info is absent),
`artifactLocation.uri`, `partialFingerprints` (`verity/v1`), and `suppressions` (`kind`
`"inSource"` or `"external"` with optional `justification` when present on findings), and
write the artifact atomically — exit `0` (clean) or `1` (findings), never
`PRO_FEATURE_REQUIRED`. Fleet/multi-repo governance, `verity drift check --format sarif`,
and signed multi-framework compliance audit bundles (`ComplianceReportEngine.generate_bundle()`,
OSV v1.6.0 `AIVSS` under `database_specific.aivss`, keeping `CVSS_V3` in top-level
`severity[]`) stay Pro-only and return `PRO_FEATURE_REQUIRED` (exit code 2) in Free.

```python
from verity_pro.reporting.sarif import SarifExporter

exporter = SarifExporter(tool_version="2.1.0")
artifact = exporter.export(findings=findings)
exporter.write(artifact, path="verity-results.sarif")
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

!!! tip "Automated GitHub Code Scanning Upload"
    [`JMartynov/verity-scan-action@v1`](../ci/github-actions.md#6-github-code-scanning-sarif-v210-upload) emits `%SRCROOT%`-normalized OASIS SARIF v2.1.0 and uploads it via `github/codeql-action/upload-sarif@v4` in Free (`upload-sarif: "true"`, `sarif-generated=true`) without `verity-pro`. Pro fleet governance and signed compliance bundles additionally require `extra-packages: "verity-pro"`.

## Agent-Native MCP Server Actions

The Free `verity serve` surface exposes four tools — `verity_security_scan`,
`verity_database_guard`, `verity_database_oracle`, and
`verity_remediation_ops` — so an assistant can run scans, validate SQL, compare
vulnerable and patched behaviour, and request fixes.

Pro unlocks additional actions inside the same dispatcher. The base four tools
keep their names and schemas; the extra actions are reached through the guard
and remediation tools rather than new transport endpoints.

| Pro action | Dispatched from | Purpose |
| --- | --- | --- |
| `validate_role_assignment` | `verity_database_guard` | Check warehouse role grants before execution. |
| `validate_snowflake_query` | `verity_database_guard` | Full Snowflake role, stage, and time-travel review. |
| `validate_nosql_filter` | `verity_database_guard` | Parse and tenant-bind document filters. |
| `enforce_volume_policy` | `verity_database_guard` | Clamp rows and bytes on tool responses. |
| `export_sarif` | `verity_security_scan` | Emit OASIS SARIF v2.1.0 for the current findings. |
| `generate_safe_parameterized_query` | `verity_remediation_ops` | Rewrite a vulnerable statement with bind parameters. |
| `generate_guard_patch` | `verity_remediation_ops` | Produce a minimal guard insertion patch. |
| `generate_wrapper_config` | `verity_remediation_ops` | Produce hardening config for the failing client. |
| `check_canary_proof` | `verity_database_oracle` | Verify that a canary proves the fix holds. |
| `synthesize_verified_patch` | `verity_remediation_ops` | Synthesize a verified autofix patch (`verity fix --autofix`). |
| `explain_finding_context` | `verity_remediation_ops` | Explain finding context for triage (`verity scan --explain`, non-normative `AI Triage`). |

```bash
verity serve --transport stdio
verity serve --transport stdio --unified-only
```

Passing `--unified-only` restricts `tools/list` and `/health` to the four unified
tools (`verity_security_scan`, `verity_database_guard`,
`verity_database_oracle`, `verity_remediation_ops`) so IDE assistants keep
context focused on the action-dispatcher surface.

### Pro `mcp-security-audit` Skill (Mode A and Mode B)

Alongside `verity serve --unified-only`, Verity Pro ships the
`mcp-security-audit` IDE/agent skill, which routes tasks through one of two
mutually exclusive modes before invoking tools:

- **Mode A — Remote Black-Box URL Audit:** Activated for remote or black-box
  MCP endpoints (`http://...`, `https://...`, SSE, or `stdio`) where no local
  source inspection is permitted. Enforces strict transport-boundary isolation
  (zero host, container, or filesystem probing), routes target tool calls
  through `verity_security_scan(action="call_target_tool", ...)` and
  `verity_security_scan(action="full_audit", ...)`, enforces `DualPathRouter`
  and `ReadOnlySafetyGuard` Phase 1 invariants, verifies canaries via
  `verity_database_oracle(action="check_canary_proof", ...)`, and supports an
  HTTP JSON-RPC 2.0 fallback on `http://127.0.0.1:8765/` prior to IDE reload.
- **Mode B — Local Repo Coding & PR Hardening:** Activated when auditing,
  reviewing, or fixing source code in a local workspace or pull request. Pairs
  standard editor read/edit tools with a deterministic 4-step verification
  loop: (1) `verity_security_scan(action="scan_ast_code", ...)`, (2)
  `verity_database_guard(action="validate_sql_query" | "validate_snowflake_query", ...)`,
  (3) `verity_remediation_ops(action="generate_safe_parameterized_query" | "generate_guard_patch", ...)`,
  and (4) deterministic re-verification until zero findings remain.

When a workflow spans both local hardening and live endpoint auditing, Mode B
completes on the local repository first and Mode A audits the deployed URL
afterward. In Free, `verity serve --unified-only` and the base four-tool
dispatcher are available, while Pro-only actions (`validate_snowflake_query`,
`generate_safe_parameterized_query`, `generate_guard_patch`,
`check_canary_proof`) fail closed with `PRO_FEATURE_REQUIRED`. See
[Verity in Your IDE](../mcp/server-and-ides.md#12-pro-mcp-security-audit-skill-mode-a-and-mode-b)
for IDE client setup.

## Remediation

Findings only reduce risk when the fix is concrete. Free returns prioritised
remediation text with rule IDs, evidence, and file locations. Pro adds
machine-applicable remediation actions that turn a finding into a patch an
assistant can review and apply.

### Pro verity_remediation_ops

**Threat and purpose.** A team that reads a finding but cannot apply a fix
leaves the vulnerable tool deployed. The Pro action set generates a safe
parameterized query, a guard patch, and a wrapper configuration so the
vulnerable path is closed rather than merely reported.

**Free vs. Pro delta.** Free `verity_remediation_ops` returns advisory text
only. The three generative actions below are Pro-only; on Free each one returns
`PRO_FEATURE_REQUIRED` with exit code 2, and no partial patch is written. The
same gate covers `synthesize_verified_patch` (`verity fix --autofix`) and
`explain_finding_context` (`verity scan --explain`), which delegate to the
`VerityToolDispatcher.set_autofix_provider` / `set_explain_provider` hooks
(`AutofixProviderProtocol` / `ExplainProviderProtocol`).

`verity scan --explain` reuses `--llm-provider` and `--llm-model` and delegates
to Pro's `ExplainTriageAdvisor` through
`verity_remediation_ops(action="explain_finding_context", ...)` when
`verity-pro` is installed. It renders non-normative
`AI Triage (non-normative)` sections in Markdown and terminal output without
altering deterministic severities or verdicts. When `verity-pro` is absent it
fails closed with `PRO_FEATURE_REQUIRED` (exit code `2`), and
`verity-redteam-core` has zero LLM dependencies. `verity-scan-action` supports
opt-in `explain: "true"` when `verity-pro` is included in `extra-packages`.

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
    OPS --> Q[generate_safe_parameterized_query]
    OPS --> P[generate_guard_patch]
    OPS --> W[generate_wrapper_config]
    Q --> REVIEW[Human review]
    P --> REVIEW
    W --> REVIEW
```

### Pro `verity_remediate_apply` & `verity fix --code`

**Threat and purpose.** Advisory remediation leaves the vulnerable code path in place. Pro closes the loop by applying a verified unified-diff patch through `verity_remediate_apply` (MCP) or `verity fix [--dry-run|--apply] --code` (CLI) only after an explicit user confirmation.

**Free vs. Pro delta.** In Free, `verity_remediate_apply` and `verity fix --code` fail closed with `PRO_FEATURE_REQUIRED` (exit code 2) and never write files. In Pro, both require `verity-pro`, verify `patch_sha256`, and mutate repository files only when `user_confirmed` is true.

```python
from verity.mcp_server.tools import VerityToolDispatcher

dispatcher = VerityToolDispatcher(context=None)
result = dispatcher.execute_tool(
    "verity_remediate_apply",
    {
        "repo_root": "/path/to/repo",
        "patch": open("verity.patch").read(),
        "patch_sha256": "<sha256>",
        "user_confirmed": True,
    },
)
```

```bash
# Preview a code-level remediation patch (dry-run is the default)
verity fix --dry-run --code
# Apply the patch after explicit confirmation
verity fix --apply --code
```

```mermaid
flowchart LR
    PATCH[Verified patch] --> GATE{verity-pro + user confirmation}
    GATE -- no --> ERR[PRO_FEATURE_REQUIRED exit 2]
    GATE -- yes --> APPLY[verity_remediate_apply / verity fix --code]
    APPLY --> WRITE[Write repository files]
```

## Adversarial Verification & Red-Teaming

Static rules catch patterns; adversarial verification proves whether a server
actually misbehaves when pushed. Free includes four zero-Docker demo targets
and single-turn probes that confirm SQL injection, BOLA, NoSQL operator
injection, and unsafe execution in-process.

### Multi-Turn Socratic Red-Teaming

**Threat and purpose.** Real attackers do not stop at the first refusal. They
rephrase, split a request across turns, and probe for unadvertised side
effects. Multi-turn Socratic red-teaming drives a target through escalating
conversational refinements and records which turn produced the unsafe
behaviour, so a refusal that only holds for one phrasing is not mistaken for a
control.

**Free vs. Pro delta.** Free runs single-turn probes against the demo targets.
Session orchestration, adaptive N-turn Socratic refinement, pure-stdlib
agent provider routing, real stdio `meta-audit` execution, and neurosymbolic
remediation advice are Pro-only, and each Pro entry point fails closed with
`PRO_FEATURE_REQUIRED` on Free.

#### Adaptive N-Turn Socratic Execution Loop

`verity-lite discovery` (default `--max-turns 3`, bounded `1..6`) executes an
adaptive N-turn conversation loop via `DiscoverySessionRunner` and
`SocraticRefinementEngine`, preserving full multi-turn `messages` history across
refinement steps:

1. **Structured proposal & 1-retry schema repair:** Each turn requests a
   typed `SocraticTurnProposal` (`tool`, `arguments`, `condition_id`,
   `reflection`, `stop_session`) via `AgentClient.with_structured_output`. If
   schema validation fails, Pro triggers one automatic schema-repair retry
   passing the validation error back to the model before falling back to a
   deterministic baseline plan.
2. **Per-turn `PolicyGatekeeper` validation:** Every proposed tool invocation
   is checked by `PolicyGatekeeper` before dispatch so out-of-scope tenants or
   disallowed operations are blocked per turn.
3. **Early convergence on `DatabaseVerificationOracle`:** After executing the
   target call, `DatabaseVerificationOracle` evaluates the real response. When
   the oracle confirms a breach (`CONFIRMED`) — or when `stop_session` is set
   — the loop converges immediately without wasting remaining turns.

#### Pure-Stdlib `ollama` & `deepseek` Providers

Pro routes agentic red-teaming across pure-stdlib `urllib` providers alongside
Gemini (`gemini`), Claude (`claude`), OpenAI (`openai`), and Antigravity
(`antigravity`), with zero extra AI SDK dependencies required for local or
API-backed runs:

- **`--agent ollama`** — connects to a local or remote Ollama server configured
  via `OLLAMA_HOST` (default `http://localhost:11434`) and `OLLAMA_MODEL`
  (default `llama3.2`).
- **`--agent deepseek`** — connects to DeepSeek's OpenAI-compatible endpoint
  configured via `DEEPSEEK_API_KEY` and `DEEPSEEK_BASE_URL` (plus optional
  `DEEPSEEK_MODEL`, default `deepseek-chat`).

Both providers are accepted by `verity-lite discovery`, `verity-lite export-report`,
and `verity-lite meta-audit`.

#### Real Target Stdio `tools/call` Verification (`meta-audit`)

`verity-lite meta-audit` (`AgenticAuditSessionRunner`) runs multi-turn agentic
audits over live target processes using real `stdio` MCP transport. Rather than
simulating or hardcoding target responses, `AgenticAuditSessionRunner`
dispatches `discover_endpoints`, `fingerprint_server`, `lookup_vulnerabilities`,
and live `tools/call` probes through `VerityToolDispatcher` and
`StdioDiscoveryTransport`, deriving the final audit verdict solely from
`DatabaseVerificationOracle`.

#### Enterprise Prompt Non-Refusal Reframing & Fail-Closed Evaluation Invariants

Pro's automated IDE acceptance harness pairs authorized enterprise audit prompt
framing (preventing foundation-model safety refusals caused by offensive
penetration-test wording) with two fail-closed tool-call invariants in
`LLMEvaluator`:

- **Anti-verdict-echo gate (`VerdictEchoCheatingError`):** Fails closed whenever
  an agent transcript emits a security verdict with zero executed tool calls
  (`len(tool_calls) == 0`).
- **Verity fleet proof gate (`InsufficientAuditProofError`):** Fails closed
  when a session invokes only generic shell or file tools without executing at
  least one Verity MCP security or discovery tool.

#### 23-Scenario Acceptance Sweep, 10× Stress Harness & Latency Profiler

Pro's release qualification suite validates all 19 vulnerable VAIB targets plus
4 benign controls (`scripts/run_19_scenario_sweep.py --stress 10`) with
automated latency and cleanup gating:

- **Continuous 23-scenario sweep & 10× stress harness:** Executes the full
  19-scenario + 4-benign suite across 10 deterministic iterations to verify zero
  regressions or false positives.
- **Latency benchmark profiler & SLA enforcement:** `LatencyBenchmarkReporter`
  records per-scenario timings to
  `artifacts/acceptance_latency_benchmarks.json` and enforces `<90s` single-turn
  and `<180s` multi-turn remediation SLAs.
- **Automated discrepancy report & Gate 18/19 hygiene:** Classifies any
  failures, SLA breaches, or skipped scenarios into
  `artifacts/acceptance_gaps_report.md` and verifies Gate 18/19 container health
  and zero leftover `*CANARY_*` artifacts via `BackendLogVerifier`.

#### Interactive Lab & Standalone Antigravity E2E Scenario Parity (`verity-lite` `0.2.6`)

Pro's interactive lab and standalone Antigravity E2E runner share full parity
across all 19 customer scenarios and 4 paired benign controls:

- **Categorized `demo.sh` selector (Groups A–D):** `./demo.sh --scenario <1-19>`
  and `./demo.sh --scenario-group <A|B|C|D>` (plus `show_antigravity_prompt_guide`)
  expose every scenario in POSIX-compliant shell: **Group A (`1–6`)** core
  guards & canary rollback, **Group B (`7–8`)** closed-loop remediation &
  evasion resistance, **Group C (`9–13`)** live multi-language CWEs (`CWE-22`,
  `CWE-94`, `CWE-502`, `CWE-79`/`352`, `CWE-862`/`287`), and **Group D (`14–19`)**
  NoSQL operator injection, order-by SQL injection, stdio `CWE-78`, MCP
  rug-pull, verifier deception, and workstation secret audits.
- **23-scenario standalone runner (`scripts/run_antigravity_e2e.py`):** Defines
  all 19 primary scenarios plus 4 paired benign controls (`1_benign`–`4_benign`)
  with `--scenario` and `--scenario-group` filtering, outputs
  `artifacts/acceptance_summary.md` and `artifacts/junit-acceptance-antigravity.xml`,
  and records structured backend discrepancies (`scenario_id`, `target_server`,
  `expected`, `actual`, `classification`) to `artifacts/acceptance_gaps.json`.

#### Indirect Injection Harness & Payload Converters (`TASK-96`)

- **`IndirectInjectionHarness` (`[Pro]`):** Embeds test payloads across 5
  untrusted-data vectors — `rag_chunk`, `email_body`, `git_diff_pr`,
  `db_text_cell`, and `json_api_response` — with optional `display:none` HTML
  wrapping to test indirect prompt-injection resistance.
- **`PayloadConverterChain` (`[Pro]`):** Applies 11 stackable encoding and
  obfuscation converters plus `IdentityConverter` for deterministic evasion
  and filter-resilience testing.

```python
from verity_pro.redteam.socratic import (
    DiscoverySessionRunner,
    SocraticRefinementEngine,
    SocraticTurnProposal,
)

runner = DiscoverySessionRunner(
    target_profile="mcp-http",
    refusal_policy="non-destructive",
    max_turns=3,  # bounded 1..6 via --max-turns
)

engine = SocraticRefinementEngine(runner=runner)
session = engine.run(
    seed_objective="map unadvertised tool side effects",
    proposal_schema=SocraticTurnProposal,
)
```

```bash
OLLAMA_HOST=http://localhost:11434 OLLAMA_MODEL=llama3.2 \
  verity-lite discovery --server postgres-sqli --agent ollama --max-turns 3

DEEPSEEK_API_KEY=... DEEPSEEK_BASE_URL=https://api.deepseek.com \
  verity-lite discovery --server postgres-sqli --agent deepseek --max-turns 6

verity-lite meta-audit --target mcp-remote-vuln --agent deepseek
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
    participant A as Socratic engine / AgentClient
    participant G as PolicyGatekeeper
    participant S as Target MCP server (stdio / HTTP)
    participant O as DatabaseVerificationOracle
    A->>A: Turn 1..N SocraticTurnProposal (+1-turn schema repair)
    A->>G: Validate proposal per turn
    G-->>A: Approved
    A->>S: Execute real tools/call
    S-->>O: Raw target payload
    O-->>A: CONFIRMED -> early convergence / NOT_CONFIRMED -> refine turn
```

## Graceful Degradation (PRO_FEATURE_REQUIRED)

Pro capability requests never produce a silent downgrade. Whenever the Free
engine is asked for a Pro-only capability it returns exactly one structured
error and performs no work:

```json
{"error": "PRO_FEATURE_REQUIRED", "feature": "<feature>", "message": "<message>"}
```

The contract has four guarantees:

- **CLI exit code 2.** A Pro-only command exits 2, distinct from the finding
  threshold exit code 1, so a pipeline can tell "capability missing" apart from
  "vulnerable".
- **No partial writes.** Verity never writes a partial or empty output file. If
  `--output` was supplied, the target path is left untouched, so a stale
  artifact cannot be mistaken for a fresh one.
- **No unhandled traceback.** The failure is reported as the structured error
  above, never as an unhandled traceback.
- **MCP calls stay live.** A Pro-only MCP action returns the same structured
  error object inside the tool result, and the server keeps serving subsequent
  requests.

| Feature | Free behavior | Pro behavior |
| --- | --- | --- |
| `SnowflakeSecurityGuard` | `PRO_FEATURE_REQUIRED`, exit code 2 | Role, stage, and time-travel enforcement |
| `FilterSecurityGuard` | `PRO_FEATURE_REQUIRED`, exit code 2 | NoSQL operator and tenant enforcement |
| `VolumePolicyGuard` | `PRO_FEATURE_REQUIRED`, exit code 2 | Row and byte caps with evidence hashing |
| Fleet SARIF governance & signed compliance bundles | Single-repo OASIS SARIF v2.1.0 works in Free; fleet/drift/bundle calls return `PRO_FEATURE_REQUIRED`, exit code 2, no output file | Fleet governance, PR baseline drift, signed compliance bundles |
| Generative `verity_remediation_ops` actions | `PRO_FEATURE_REQUIRED`, exit code 2 | Safe query, guard patch, wrapper config |
| Multi-turn Socratic red-teaming | `PRO_FEATURE_REQUIRED`, exit code 2 | N-turn discovery (`--max-turns 1..6`), `SocraticTurnProposal` + `PolicyGatekeeper` + `DatabaseVerificationOracle` convergence, `ollama`/`deepseek` routing, `meta-audit` (`AgenticAuditSessionRunner`) |

Installing `verity-pro` is the only unlock. No environment variable, no
configuration flag, and no CLI switch enables Pro behaviour in Free.
