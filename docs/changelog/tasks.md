# Task Changelog (M01 - M78)

This changelog is generated from `TASK_BOARD.md` and
`docs/tasks/*.md` by `scripts/build_docs_portal.py`. It merges the
release narrative with the engineering ledger so auditors can trace
any behaviour back to a milestone and a verification command.

Discovered task specifications with frontmatter `task_id`:

`M30`, `M31`, `M32`, `M33`, `M34`, `M35`, `M36`, `M37`, `TASK-94`, `M39`, `M40`, `M41`, `M42`, `M43`, `M44`, `M45`, `M46`, `M47`, `M48`, `M49`, `M50`, `M51`, `M52`, `M53`, `M54`, `M55`, `M56`, `M57`, `M58`, `M59`, `M60`, `M61`, `M62`, `M63`, `M64`, `M65`, `M66`, `M67`, `M68`, `M69`, `M70`, `M71`, `M72`, `M73`, `M74`, `M75`, `M76`, `M77`, `M78`

## Release Notes

### v0.2.0 — Open-Core Release

The first published open-core release. It ships the standalone
`verity-redteam-core` distribution with the workstation scanner, the
free CLI (`scan`, `test`, `serve`), the deterministic SQL AST guard,
and the four zero-Docker targets. The release was verified inside
empty containers from both the built wheel and PyPI.

### v0.2.1 — Hardening Patch

A hardening patch on top of the 0.2.0 surface. It tightens
credential-shape detection, dialect-aware SQL validation, offline and
air-gapped behaviour, and the reporting/parity guards that keep the
documentation honest.

### v0.2.2 — Unified Scan CLI, SBOM & Inventory Drift

Extends `verity scan` with 17-client discovery and JSONC comment
stripping (`--client`, `--scan-global`), composable `--scanners`,
offline BK-Tree typosquatting, multi-server conflict detection,
transitive call-graph reachability (`--call-analysis`, `--reachable-only`,
`--manifest`), OWASP MCP Top 10 / LLM Top 10 compliance scorecards
(`--compliance`, `--fail-on-non-compliant`), CycloneDX 1.6 and SPDX 2.3
SBOM export (`--format cyclonedx|spdx`), inventory drift baselines
(`--save-inventory-baseline`, `--compare-inventory-baseline`,
`--fail-on-drift`), and `verity_security_scan` MCP parity.

### v0.2.6 — Agent Skill Scanner & Cross-Tool Toxic Flow Analysis

Adds `InstructionFileScanner` (`--skills`, covering `SKILL.md`,
`.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, and
`.github/copilot-instructions.md` including YAML frontmatter and
hidden HTML comments) and deterministic `ToxicFlowAnalyzer`
(`--toxic-flows` / `--live-probe`, emitting
`VERITY-TOXIC-FLOW-LETHAL-TRIFECTA` and
`VERITY-TOXIC-FLOW-POISONED-EXFIL`).

### v0.2.7 — Authenticated Remote Probing & Bait-and-Switch Detection

Adds redacted `headers` / `DiscoveredServerConfig.header_keys`
parsing and plaintext auth-header checks (`SEC-STATIC-SECRET-IN-CONFIG`,
`${ENV_VAR}` placeholders exempt), `--header` and `--bearer-token`
forwarding on `verity test --url` across Streamable HTTP and legacy
SSE with strict secret scrubbing, `--identify-as <client>` overrides
across SSE and `stdio`, and differential `--detect-bait-and-switch`
probing across `VerityDiscovery`, `claude-desktop`, and `cursor`
(`BAIT_AND_SWITCH_DETECTED`, `CRITICAL`).

### v0.2.8 — ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings

Adds deterministic `StaticRuleEvaluator.DECEPTION_RULES` (`CWE-150`,
`HIGH`) for ANSI CSI/OSC-8/`\r` injection (`VERITY-STATIC-ANSI-ESCAPE`),
Unicode BiDi overrides (`VERITY-STATIC-UNICODE-BIDI`), Unicode Tag
smuggling `U+E0000-U+E007F` (`VERITY-STATIC-UNICODE-TAG-SMUGGLING`),
and zero-width obfuscation (`VERITY-STATIC-UNICODE-ZERO-WIDTH`);
wires `ToolProfile.has_unicode_anomalies` into
`ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)`
(`VERITY-UCP-UNICODE-ANOMALY`); and adds `--visualize-ansi-codes` to
`verity scan` and `verity test` across `terminal`, `markdown`, and
`html` outputs.

### v0.2.9 — MCP Schema-Handler Drift & Structured Agent Guidance

Exposes `verify_physical_database` in `verity_database_oracle` and
`generate_safe_parameterized_query` (honoring `options["dialect"]`,
default `"postgres"`) in `verity_remediation_ops` inside
`UNIFIED_TOOL_DEFINITIONS` (`PRO_FEATURE_REQUIRED` without
`verity-pro`); wires `DualPathRouter.classify_server(...)`,
`UnknownCapabilityProfiler` plans, and `ReadOnlySafetyGuard`-safe
`next_recommended_actions` into `verity_security_scan` (`full_audit`);
and adds `verity serve --unified-only` to expose only the 4 unified
tools on `tools/list` and `/health`.

### v0.2.10 — Interactive Onboarding Wizard & Safe Config Fix

Adds `verity init` (`JsoncPatcher` lossless comment-preserving
injection, `AtomicBackupManager` pre-flight `StdioDiscoveryTransport`
handshake rollback, interactive 5-step scaffolding with
`--non-interactive -y`, and idempotent `--register-mcp
--auto-approve` writing `.agents/policies.yaml` and
`.vscode/settings.json`) and `verity fix` (dry-run preview by default
with secret scrubbing, `--write` to mutate, Free `pin-versions`,
`externalize-secrets` to a `0o600` `.env.verity`, and `harden-config`,
plus a `PRO_FEATURE_REQUIRED` exit `2` gate for `--strategy ast-sql` /
`ast-guard` / `remediate-pr` or `--path` without `verity-pro`).

### v0.2.11 — Opt-In `--llm-assist` Semantic Alignment & UCP Path B Routing

Adds the opt-in `--llm-assist` analyzer (`--llm-provider`,
`--llm-model`, `--fail-on-advisory`): a pure-stdlib
`SemanticAssistClient` pre-sanitizes `ToolSemanticCheckInput` fields and
discards drafts whose `evidence_span` is not an exact substring, emitting
advisory `VERITY-SEMANTIC-ASSIST-ADVISORY` findings that never fail a scan
unless `--fail-on-advisory` is set. Also wires
`DualPathRouter.route_server(...)` into
`ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)` for
non-empty `live_cap.tools` and fixes `TEMPLATE_INDICATORS` accuracy.

### v0.2.12 — Free PRO_FEATURE_REQUIRED Plugin Hooks for --autofix and --explain

Adds the `AutofixProviderProtocol` and `ExplainProviderProtocol` seams.
`VerityToolDispatcher.set_autofix_provider` / `set_explain_provider`
register enterprise providers, and `verity_remediation_ops` now exposes
`synthesize_verified_patch` and `explain_finding_context`. The CLI
surfaces them as `verity fix --autofix` and `verity scan --explain`,
which fail closed with `PRO_FEATURE_REQUIRED` (exit code `2`) when
`verity-pro` is absent and write no partial output.

### v0.2.13 — Bundled Snapshot Sync (6,643 Passports, 934 Vulns), Sigstore Verification & Config Scanner Dedup

Refreshes `src/verity/data/passports.json.gz` (6,643 MCP server
passports) and `src/verity/data/vulnerabilities.json.gz` (934 OSV
v1.6.0 vulnerabilities) so offline scans start from current data.
`src/verity/data_fetcher.py` gains `validate_snapshot_payload`,
`verify_snapshot_sigstore`, and `_verify_downloaded_snapshot`, which
enforce Sigstore bundle (keyless) and SHA-256 manifest verification on
remote snapshot fetches while keeping offline fallback intact.
`StaticConfigScanner` (`src/verity/onboarding/config_scanner.py`) is
consolidated onto `MultiClientConfigScanner`
(`src/verity/discovery/config_scanner.py`), delegating secret
detection, parsing, and server extraction.

### v0.2.14 — Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine

Adds deterministic multi-framework agent source scanning. Shared AST
helpers live in `src/verity/scanner/agent_common.py`
(`AgentSourceVisitor`, `detect_sink`, `module_imports`,
`call_dotted_name`), and three visitors extend them:
`src/verity/scanner/langchain_ast.py` (`LangChainAstVisitor`,
`scan_langchain_source`, `scan_langchain_file`),
`src/verity/scanner/crewai_ast.py` (`CrewAiAstVisitor`,
`scan_crewai_source`, `scan_crewai_file`,
`VERITY-AST-CREWAI-CODE-EXEC`), and
`src/verity/scanner/autogen_ast.py` (`AutoGenAstVisitor`,
`scan_autogen_source`, `scan_autogen_file`,
`VERITY-AST-AUTOGEN-NO-DOCKER`). An optional YARA engine
(`src/verity/scanner/yara_engine.py`, `YaraSignatureEngine`,
`YaraScanStatus`, `is_yara_available`, `VERITY-YARA-<rule>`)
degrades gracefully when `yara-python` is absent. All three visitors
and the YARA engine are wired into `McpAstScannerEngine`
(`src/verity/scanner/engine.py`, `_scan_python_with_frameworks` and
`yara_rules_dir`) and covered by
`tests/unit/scanner/test_multi_framework_and_yara.py`.

### v0.2.15 — Pre-Boot Maintainer & Package Reputation Scoring (0-100)

Adds a deterministic 0-100 `ReputationScorer`
(`src/verity/scanner/reputation.py`, `REPUTATION-LOW-SCORE`,
`REPUTATION-TYPOSQUAT-SUSPECT`) for uncataloged `DualPathRouter`
Path B packages. Scoring is strictly opt-in:
`DualPathRouter` (`src/verity/scanner/dual_path_router.py`) gains
`enable_reputation` / `reputation_scorer` wiring and
`ConsolidatedSecurityAuditor` (`src/verity/discovery/auditor.py`)
surfaces `REPUTATION-LOW-SCORE` / `REPUTATION-TYPOSQUAT-SUSPECT`
findings, exposed via `--min-reputation-score 0-100` on
`verity scan` (`src/verity/cli.py`). `VERITY_OFFLINE=1` /
`--offline` returns a neutral `50` fallback (`offline_fallback=True`)
with zero network I/O. Covered by `tests/unit/test_reputation.py`
and `tests/unit/test_dual_path_router.py`.

### v0.2.16 — Upstream Attribution, Provenance, OSV v1.6.0 Feeds & Cross-Ref Guardrails

Ships the zero-spam Upstream Attribution Wave (`M67`-`M69`):

- **M67 (Structured Provenance Metadata)**: `normalize_purl` and
  `validate_fingerprint_provenance_record` in
  `src/verity/fingerprint/schema_validator.py` (`PassportSchemaValidator`),
  `normalize_osv_aliases_related` plus Sigstore/manifest verification
  parameters in `src/verity/data_fetcher.py`, stdlib
  `scripts/check_git_trailers.py`, and
  `.github/workflows/validate-provenance.yml` (plus provenance trailers in
  `.github/workflows/upstream-sync.yml`).
- **M68 (Public OSV v1.6.0 Feeds & Curated Lists)**:
  `scripts/package_osv_feed.py` producing deterministic
  `osv-records.zip`, `mcp-vulnerabilities-osv.zip`, and `SHA256SUMS`,
  checksum-verified offline loading via `verify_sha256sums` /
  `load_osv_archive_offline` (`src/verity/data_fetcher.py`) and
  `VulnerabilityIndex.load_from_osv_archive` (`src/verity/lookup/index.py`),
  plus single-PR onboarding guidance in `docs/ecosystem/curated_lists.md`.
- **M69 (Cross-Repo Thread Linking Guardrail)**:
  `.github/PULL_REQUEST_TEMPLATE.md` neutral `owner/repo#123` guidance,
  stdlib `scripts/check_cross_refs.py`, and
  `.github/workflows/check-cross-refs.yml` enforcing the per-PR link cap,
  closing-keyword ban, and `@username` hygiene.

### v0.2.17 — Upstream Data Package Sync & Workflow Dispatch Guardrail

Ships the upstream data package refresh and a cross-ref workflow
operability fix:

- **Upstream data package sync**: `mcp-vulnerabilities` bumped to
  `v1.7.65` and `mcp-fingerprints` bumped to `v1.4.29`, keeping the
  offline vulnerability index and MCP server passports current.
- **`workflow_dispatch` on `check-cross-refs.yml`**: the cross-repo
  reference guardrail now supports manual `workflow_dispatch` runs
  (e.g. dry-runs from the Actions tab) in addition to the existing
  `pull_request_target` trigger. `PR_BODY` falls back to an empty
  string when `github.event.pull_request.body` is absent, so a
  manual run degrades to a no-op validation instead of erroring, and
  the body is still passed via `env` (never interpolated into `run:`).

### v0.2.18 — Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening

Ships the upstream sync hardening wave (`M70` / `TASK-127-FREE`):

- **M70 (Upstream Sync Delta Chaining & Checksum Verification)**:
  `.github/workflows/upstream-sync.yml` now downloads
  `passports.json.gz`, `vulnerabilities.json.gz`, `SHA256SUMS.txt`,
  and `RELEASE_DELTA.md` directly from GitHub Releases for the locked
  `uv.lock` versions; `scripts/format_upstream_delta.py verify` gates
  snapshot copy, and `format` embeds verbatim `RELEASE_DELTA.md`
  sections with mention hygiene and trailer preservation.
- **Cross-Repo Concurrency & Self-Trigger Hardening**:
  `mcp-vulnerabilities` (`5b52b87`) isolates distinct concurrency groups
  in `daily_sync.yml` (`mcp-vuln-data-sync`) and `cross_repo_sync.yml`
  (`mcp-vuln-cross-repo-sync`) and excludes
  `src/mcp_vulnerabilities/__init__.py` from `daily_sync.yml` push
  triggers, alongside `mcp-fingerprints` daily-sync cleanup and
  `scripts/format_sync_delta.py`.
- **Upstream Data Package Sync**: `mcp-vulnerabilities` bumped to
  `1.7.74` and `mcp-fingerprints` bumped to `1.4.32`.

### v0.2.19 — 15-Client MCP Config Parity, Unified Serve Docs & Pro Skill Routing

Ships 15-client MCP configuration parity (`M76` / `TASK-133-FREE`) and
documentation updates for unified MCP server mode and Pro skill workflows:

- **M76 (15-Client MCP Config Parity & Zed Command Unwrapping)**:
  `MultiClientConfigScanner` (`src/verity/discovery/config_scanner.py`)
  now unwraps nested `command` dicts for Zed (`path`/`args`/`env`) and
  VS Code/Copilot (`command`/`args`/`env`) so
  `DiscoveredServerConfig.command` is always a `str`, adds Linux
  Claude Desktop (`~/.config/claude-desktop/config.json`) and Windows
  Zed/Goose config paths, and scopes `<cwd>/.cursor/mcp.json` under
  `ClientType.CURSOR` (deduplicated with `WORKSPACE`), backed by
  `tests/unit/test_config_scanner_parity.py`.
- **`verity serve --unified-only` Docs**: documents restricting
  `tools/list` and `/health` to the four unified action-dispatcher
  tools (`verity_security_scan`, `verity_database_guard`,
  `verity_database_oracle`, `verity_remediation_ops`).
- **Pro `mcp-security-audit` Skill (Mode A / Mode B)**: documents
  mutually exclusive Mode A (Remote Black-Box URL Audit) and Mode B
  (Local Repo Coding & PR Hardening) workflows across `README.md`,
  `docs/mcp/server-and-ides.md`, and `docs/pro/enterprise_features.md`.

### Continuous Engineering Ledger (M12-M78)

Every change after the 0.2.0 cut lands as a tracked milestone:

- **M12** — Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support (Done)
- **M13** — Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI (Done)
- **M14** — True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support (Done)
- **M15** — Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version (Done)
- **M16** — Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values (Done)
- **M17** — Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support) (Done)
- **M18** — Sync SARIF Exporter Driver Version with `verity.__version__` (Done)
- **M19** — Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing (Done)
- **M20** — Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard (Done)
- **M21** — Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output (Done)
- **M22** — Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger (Done)
- **M23** — Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md` (Done)
- **M24** — Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing (Done)
- **M25** — Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml` (Done)
- **M26** — Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows (Done)
- **M27** — Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi` (Done)
- **M28** — Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard (Done)
- **M29** — Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`) (Done)
- **M30** — `uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`) (Done)
- **M31** — CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`) (Done)
- **M32** — Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`) (Done)
- **M33** — TypeScript / JavaScript MCP SAST Scanner (`TASK-90`) (Done)
- **M34** — Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`) (Done)
- **M35** — Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`) (Done)
- **M36** — ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`) (Done)
- **M37** — MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`) (Done)
- **M38** — Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`) (Done)
- **M39** — Python AST Real-World Rules & Import Aliases (`TASK-102`) (Done)
- **M40** — Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`) (Done)
- **M41** — Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`) (Done)
- **M42** — Pro Features Showcase & Comparison Docs in Free (`TASK-107`) (Done)
- **M43** — Free MCP Database Guard Pro Gating (`TASK-109-FREE`) (Done)
- **M44** — Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`) (Done)
- **M45** — Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`) (Done)
- **M46** — Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`) (Done)
- **M47** — Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`) (Done)
- **M48** — Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`) (Done)
- **M49** — Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`) (Done)
- **M50** — Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`) (Done)
- **M51** — Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`) (Done)
- **M52** — Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`) (Done)
- **M53** — Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`) (Done)
- **M54** — GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`) (Done)
- **M55** — CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`) (Done)
- **M56** — Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`) (Done)
- **M57** — Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`) (Done)
- **M58** — LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`) (Done)
- **M59** — Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`) (Done)
- **M60** — JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`) (Done)
- **M61** — Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`) (Done)
- **M62** — Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`) (Done)
- **M63** — `verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`) (Done)
- **M64** — Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`) (Done)
- **M65** — Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`) (Done)
- **M66** — Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`) (Done)
- **M67** — Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`) (Done)
- **M68** — Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`) (Done)
- **M69** — Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`) (Done)
- **M70** — Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`) (Done)
- **M71** — Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`) (Done)
- **M72** — Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`) (Done)
- **M73** — External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`) (Done)
- **M74** — Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`) (Done)
- **M75** — OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`) (Done)
- **M76** — 15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`) (Done)
- **M77** — SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`) (Done)
- **M78** — Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`) (Done)

## Task Verification Matrix

| Task | Milestone | Status | Verification |
| --- | --- | --- | --- |
| — | M01 | Done | `uv run pytest tests/ -q` |
| — | M02 | Done | `uv run pytest tests/ -q` |
| — | M03 | Done | `uv run pytest tests/ -q` |
| — | M04 | Done | `uv run pytest tests/ -q` |
| — | M05 | Done | `uv run pytest tests/ -q` |
| — | M06 | Done | `uv run pytest tests/ -q` |
| — | M07 | Done | `uvx --from verity-redteam-core verity scan --offline` |
| — | M08 | Done | `uvx --from verity-redteam-core verity scan --offline` |
| — | M09 | Done | `uvx --from verity-redteam-core verity scan --offline` |
| — | M10 | Done | `uvx --from verity-redteam-core verity scan --offline` |
| — | M11 | Done | `uvx --from verity-redteam-core verity scan --offline` |
| — | M12 | Done | `uv run pytest tests/unit -q` |
| — | M13 | Done | `uv run pytest tests/unit -q` |
| — | M14 | Done | `uv run pytest tests/unit -q` |
| — | M15 | Done | `uv run pytest tests/unit -q` |
| — | M16 | Done | `uv run pytest tests/unit -q` |
| — | M17 | Done | `uv run pytest tests/unit -q` |
| — | M18 | Done | `uv run pytest tests/unit -q` |
| — | M19 | Done | `uv run pytest tests/unit -q` |
| — | M20 | Done | `uv run pytest tests/unit -q` |
| — | M21 | Done | `uv run pytest tests/unit -q` |
| — | M22 | Done | `uv run pytest tests/unit -q` |
| — | M23 | Done | `uv run pytest tests/unit -q` |
| — | M24 | Done | `uv run pytest tests/unit -q` |
| — | M25 | Done | `uv run pytest tests/unit -q` |
| — | M26 | Done | `uv run pytest tests/unit -q` |
| — | M27 | Done | `uv run pytest tests/unit -q` |
| — | M28 | Done | `uv run pytest tests/unit -q` |
| — | M29 | Done | `uv run pytest tests/unit -q` |
| TASK-79 | M30 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-80 | M31 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-81 | M32 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-90 | M33 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-91 | M34 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-92 | M35 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-93 | M36 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-85 | M37 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-94 | M38 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-102 | M39 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-103 | M40 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-104 | M41 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-107 | M42 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-109 | M43 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-106 | M44 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-110 | M45 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-82 | M46 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-83 | M47 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-84 | M48 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-87 | M49 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-88 | M50 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-94 | M51 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-95 | M52 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-97 | M53 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-111 | M54 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-112 | M55 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-113 | M56 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-114 | M57 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-115 | M58 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-116 | M59 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-117 | M60 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-118 | M61 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-119 | M62 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-120 | M63 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-121 | M64 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-122 | M65 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-123 | M66 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-124 | M67 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-125 | M68 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-126 | M69 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-127 | M70 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-128 | M71 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-129 | M72 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-130 | M73 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-131, TASK-125 | M74 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-132 | M75 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-133 | M76 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-134 | M77 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |
| TASK-135 | M78 | Done | `uv run pytest tests/ -q && uv run ruff check src tests` |

## Detailed Engineering Notes

### M01 — Plugin Foundation & Core MCP Server

- **Phase:** Foundation
- **Status:** Done
- **Scope:** Plugin protocols, entry points, stdlib JSON-RPC MCP server
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M02 — Workstation Discovery & Static Screening

- **Phase:** Foundation
- **Status:** Done
- **Scope:** 9-client scanner, 13-rule StaticRuleEvaluator, fingerprinting, OSV cache
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M03 — Deterministic SQL AST Guard

- **Phase:** Foundation
- **Status:** Done
- **Scope:** Cohesive 245-line `SqlSecurityGuard` (`sqlglot`), Pro Snowflake guard
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M04 — Link `verity-pro` to `verity-core` via `uv` Workspace

- **Phase:** Foundation
- **Status:** Done
- **Scope:** `[tool.uv.sources]`, `src/verity_pro/` packaging, remove duplicated core
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M05 — Net-New Free CLI & 4 In-Memory Synthetic Targets

- **Phase:** Foundation
- **Status:** Done
- **Scope:** `verity scan`, `test --demo`, `serve`, Rich tables, 4 zero-Docker targets
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M06 — CI/CD & Launch Readiness

- **Phase:** Foundation
- **Status:** Done
- **Scope:** Multi-platform GitHub Actions matrix, `uv build` wheel, Pro regression
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/ -q`

### M07 — CLI Parity, `ConsolidatedSecurityAuditor` Wiring & YAML Config Support

- **Phase:** v0.2.0 Open-Core Engine
- **Status:** Done
- **Scope:** Wire secret scrubbing, shell wrappers, OSV CVEs & YAML parsing into `verity scan`
- **Task references:** no linked task file
- **Verification:** `uvx --from verity-redteam-core verity scan --offline`

### M08 — Ground-Zero Empty-Container E2E Customer Verification Suite

- **Phase:** v0.2.0 Open-Core Engine
- **Status:** Done
- **Scope:** Clean-room Docker matrix (`wheel`/`pypi`), real + fixture MCP targets, 6 scenarios
- **Task references:** no linked task file
- **Verification:** `uvx --from verity-redteam-core verity scan --offline`

### M09 — Dynamic, Narrow Terminal Screencast GIF (Charmbracelet VHS in Docker)

- **Phase:** v0.2.0 Open-Core Engine
- **Status:** Done
- **Scope:** Reproducible VHS `.tape` (`~860x440`), 4 live scenes, `gifsicle`-optimized `demo.gif`
- **Task references:** no linked task file
- **Verification:** `uvx --from verity-redteam-core verity scan --offline`

### M10 — Customer-Focused `README.md` Restructure & CLI Documentation Parity Test

- **Phase:** v0.2.0 Open-Core Engine
- **Status:** Done
- **Scope:** Pain-point-first README with container-verified outputs, `demo.gif`, CI parity test
- **Task references:** no linked task file
- **Verification:** `uvx --from verity-redteam-core verity scan --offline`

### M11 — Credential Detection Hardening, Packaging/Display Polish & `v0.2.0` PyPI Release

- **Phase:** v0.2.0 Open-Core Engine
- **Status:** Done
- **Scope:** DSN & value-pattern secret checks, SPDX license, `Rule` `no_wrap=True`, `v0.2.0` publish + live PyPI E2E
- **Task references:** no linked task file
- **Verification:** `uvx --from verity-redteam-core verity scan --offline`

### M12 — Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Incremental SSE frame parser, Streamable HTTP `mcp-session-id`, legacy SSE endpoint, unit tests & real `FastMCP` E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M13 — Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** `detect_rug_pull` MCP action, `verity test --save-baseline`/`--baseline`, unit tests & mutable server E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M14 — True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Zero-socket `VERITY_OFFLINE` across `data_fetcher`/matchers, expired-cache/baseline, unit tests & `--network none` E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M15 — Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Return `None` for unpinned version, emit `SEC-STATIC-UNPINNED-PACKAGE`, unit tests & real `mcp-remote` E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M16 — Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Shared credential pattern registry, extended key names, full scrubbing, unit tests & container E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M17 — Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Pass `read=dialect` (default `postgres`), expose `--dialect` on `verity test --sql` & `verity_database_guard`, unit tests & SQLite/MySQL E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M18 — Sync SARIF Exporter Driver Version with `verity.__version__`

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Replace hardcoded `"0.1.0"` in `_stdlib_sarif_exporter` with `verity.__version__`, unit tests & container SARIF E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M19 — Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Expose `--live-probe` on `verity scan`, thread into `auditor.audit_server()`, isolate dead servers, unit tests & container E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M20 — Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Add 4-badge Hero row above tagline in `README.md`, doc parity guard & wheel metadata container check
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M21 — Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Sync two ellipsized README tables to snapshots `01`/`02`, run full `verity test --demo` in Scene 4, re-record `demo.gif` & parity tests
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M22 — Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Guard `.github/workflows/workflow.yaml` duplicate PyPI upload, publish `v0.2.0` GitHub Release notes, workflow unit test & PyPI E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M23 — Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md`

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Make PyPI primary install path, move source build into `<details>`, add parity test & cold PyPI container check
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M24 — Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Add `DATABASE_URL` DSN + safe twin, `CUSTOM_FIELD=sk-…` leak assertions, and live DVMCP `verity test --command` probing
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M25 — Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml`

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Add nightly `0 4 * * *` cron trigger to `e2e-containers.yml` and workflow hygiene unit test
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M26 — Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Upgrade `actions/checkout` and `astral-sh/setup-uv` to Node-24-ready versions across all 4 workflows + unit test
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M27 — Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi`

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Guard `uv build` behind `INSTALL_SOURCE=wheel`, clean stale wheels, unit test & dual-mode container E2E
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M28 — Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Replace `verity-core` with `verity-redteam-core` in `AGENTS.md` and extend `test_no_stale_package_references`
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M29 — Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Harvest `PVTI_…` item IDs via `gh project item-list 5`, backfill `M1`–`M11` rows/sections, add dynamic parity guard
- **Task references:** no linked task file
- **Verification:** `uv run pytest tests/unit -q`

### M30 — `uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Dual `verity`/`verity-redteam-core` entrypoints, `-V`/`--version`, `[project.urls]`, `generate_homebrew_formula.py`, live `JMartynov/homebrew-tap` (`v0.2.2`)
- **Task references:** TASK-79
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M31 — CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Stdlib `verity.baseline` (`paths`, `fingerprint`, `ignore`, `inline`, `store`), `--fail-on-severity`, multi-file `--path`, MCP parity (`--format sarif` Pro-gated per `M40`)
- **Task references:** TASK-80
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M32 — Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** `.pre-commit-hooks.yaml` (`verity-scan`, `verity-scan-configs`, `verity-scan-uvx`), `action.yml`, `.github/workflows/test_action.yml`, README/portal docs, live `JMartynov/verity-scan-action@v1` (`v0.2.3`)
- **Task references:** TASK-81
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M33 — TypeScript / JavaScript MCP SAST Scanner (`TASK-90`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Polyglot `.ts`/`.tsx`/`.js`/`.mjs` discovery in `McpAstScannerEngine`, `typescript_ast.py`, 5 `VERITY-AST-TS-*` sink rules, UCP/StaticRule wiring (`v0.2.5`)
- **Task references:** TASK-90
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M34 — Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** `InstructionFileScanner` (6 formats), `ToxicFlowAnalyzer` lethal-trifecta correlation (`VERITY-TOXIC-FLOW-*`), `--skills` / `--toxic-flows` (`v0.2.6`)
- **Task references:** TASK-91
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M35 — Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** `DiscoveredServerConfig.headers` (redacted `header_keys`), `--header`/`--bearer-token`, `--identify-as`, differential `--detect-bait-and-switch` (`v0.2.7`)
- **Task references:** TASK-92
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M36 — ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Explicit ANSI/BiDi/Tag/zero-width `StaticRuleEvaluator` rules, `VERITY-UCP-UNICODE-ANOMALY` wiring, `--visualize-ansi-codes` (`v0.2.8`)
- **Task references:** TASK-93
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M37 — MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`)

- **Phase:** Hardening & Parity
- **Status:** Done
- **Scope:** Expose `verify_physical_database` / `generate_safe_parameterized_query` in `schemas.py`, `DualPathRouter` + `next_recommended_actions`, `--unified-only` (`v0.2.9`)
- **Task references:** TASK-85
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M38 — Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`)

- **Phase:** Customer Documentation Portal
- **Status:** Done
- **Scope:** MkDocs Material portal (`mkdocs.yml`), 10 deep guides/catalogs, `scripts/build_docs_portal.py`, GitHub Pages workflow
- **Task references:** TASK-94
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M39 — Python AST Real-World Rules & Import Aliases (`TASK-102`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** Alias resolution in `visit_Call` plus real def-use CWE-22 / CWE-89 / CWE-862 rules in `src/verity/scanner/python_ast.py`
- **Task references:** TASK-102
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M40 — Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** `_pro_plugin_available()` SARIF gate (`PRO_FEATURE_REQUIRED`, exit code `2`) and real `line_number` / `uri` in `src/verity/cli.py`
- **Task references:** TASK-103
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M41 — Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** Tier 1 / Tier 2 homepage, single auxiliary appendix, and runtime-registry parity (`STATIC_RULE_IDS`, `AST_RULE_IDS`, `TARGET_SLUGS`, `MCP_TOOL_NAMES`)
- **Task references:** TASK-104
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M42 — Pro Features Showcase & Comparison Docs in Free (`TASK-107`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** `docs/pro/enterprise_features.md`, Free vs Pro matrix, `PRO_FEATURE_REQUIRED` contract
- **Task references:** TASK-107
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M43 — Free MCP Database Guard Pro Gating (`TASK-109-FREE`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** `PRO_FEATURE_REQUIRED` gate for `validate_nosql_filter` and `enforce_volume_policy` in `src/verity/mcp_server/handlers/database_guard.py`
- **Task references:** TASK-109
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M44 — Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** Destructive-verb blocking in `readonly_guard.py` and formula de-hardcoding in `dual_path_router.py`
- **Task references:** TASK-106
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M45 — Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`)

- **Phase:** Feature Realism & Product Alignment
- **Status:** Done
- **Scope:** `README.md` Tier 1 / Tier 2 focus, Pro showcase, and registry / badge parity
- **Task references:** TASK-110
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M46 — Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** 17-client discovery with JSONC, composable `--scanners`, offline BK-Tree typosquat, conflicts, reachability, OWASP scorecards, CycloneDX/SPDX SBOM, inventory drift, MCP parity (`v0.2.2`)
- **Task references:** TASK-82
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M47 — Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Interactive loopback HTTP+SSE control center, Hero Quick-Launch & 6 full-feature views, 4-layer DNS-rebinding/CSP/token security, `activity.py` 1-line logger, secret-scrubbed indexer, `ViewerRegistry`
- **Task references:** TASK-83
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M48 — Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Lossless `JsoncPatcher`, `AtomicBackupManager` rollback, `verity init` wizard & `verity fix` dry-run/write config remediation (`v0.2.10`)
- **Task references:** TASK-84
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M49 — Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Wire `DualPathRouter` in `auditor.py`, fix `TEMPLATE_INDICATORS`, pure-stdlib `semantic_assist.py` with exact `evidence_span` guard, `--llm-assist` (`v0.2.11`)
- **Task references:** TASK-87
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M50 — Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `set_autofix_provider`/`set_explain_provider`, `synthesize_verified_patch`/`explain_finding_context` schemas, `PRO_FEATURE_REQUIRED` gates (`v0.2.12`)
- **Task references:** TASK-88
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M51 — Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** 6,643 passports + 934 OSV vulns bundled sync, Sigstore/manifest verification in `data_fetcher.py`, dedup `StaticConfigScanner` (`v0.2.13`)
- **Task references:** TASK-94
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M52 — Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `agent_common.py`, `langchain_ast.py`, `crewai_ast.py`, `autogen_ast.py` visitors + optional `yara_engine.py` graceful fallback (`v0.2.14`)
- **Task references:** TASK-95
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M53 — Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Opt-in `ReputationScorer` (0-100) on `DualPathRouter` Path B, `--min-reputation-score` CLI flag, `VERITY_OFFLINE=1` neutral fallback (`v0.2.15`)
- **Task references:** TASK-97
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M54 — GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Fix `homebrew-tap.yml` fallback/`--from-lock`/`ruby -c`/`HOMEBREW_TAP_TOKEN` preflight, GitHub Release assets + post-publish PyPI E2E in `workflow.yaml`, add `upstream-sync.yml`
- **Task references:** TASK-111
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M55 — CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Dynamic workflow discovery in `test_workflow_hygiene.py`, dynamic `VERITY_VERSION` across E2E Dockerfiles & parity tests, `scripts` ruff + portal PR check
- **Task references:** TASK-112
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M56 — Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Remove SARIF Pro gate in `cli.py`, `viewer/actions.py`, `findings.js`, `action.yml`; preserve `artifactLocation.uri`, `region.startLine`, `verity.__version__`
- **Task references:** TASK-113
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M57 — Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Always-on 4-layer ANSI/BiDi/tag/zero-width escaping (`<=240` chars), `evidence.escaped_snippet`, `<untrusted_evidence nonce="...">`, TTY-only `--visualize-ansi-codes`, pure JSON/SARIF `stdout` (`v0.6.0`, commits `699d799`, `db3952b`)
- **Task references:** TASK-114
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M58 — LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Top-level `schema_version: "1.0"`, `status`, `exit_code`, `command_succeeded: true` on exit 0/1, 6 `ERR_*` codes + `next_action`, `--compliance` `control_matrix` in `sbom.py` & Markdown (commit `75b9ba7`)
- **Task references:** TASK-115
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M59 — Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Default 3 read-only tools (`verity_scan`, `verity_policy_check`, `verity_remediate_preview`) + 2 prompts, `--legacy-tools`/`--profile db`, omit unlicensed Pro tools (`retryable: false`), `stdio` default
- **Task references:** TASK-116
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M60 — JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `verity mcp install`/`rollback`, `--scope project`/`user`, `tokenize_jsonc` + `AtomicBackupManager`, `resolve_durable_mcp_command`, client-aware `--dry-run`-default `verity fix`
- **Task references:** TASK-117
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M61 — Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Zero-init defaults + `.verity/` `.gitignore` hint, project-scoped `MultiClientConfigScanner` (`--global` opt-in, `stale_config`), loopback `info`/`low` tuning
- **Task references:** TASK-118
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M62 — Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `!sys.stdin.isatty()` / `--yes` non-blocking init, injection-safe `.agents/skills/verity-security/SKILL.md` (`--no-skill`), `--update-agents-md` opt-in
- **Task references:** TASK-119
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M63 — `verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Validate configs, `SKILL.md`, durable MCP GUI spawnability, Ollama `/api/tags` (`250 ms`), non-secret auth refs, cached probes (`<300 ms`), `--check-keychain`, `--smoke`
- **Task references:** TASK-120
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M64 — Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `StdioDiscoveryTransport` shell denylist, stripped env + isolated `TMPDIR`/`HOME`, `1 MiB`/`10s`/`os.killpg`, `sandbox-exec`/`bwrap`, `verity lock` + canonical `tool_sha256` drift
- **Task references:** TASK-121
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M65 — Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `httpx` (`trust_env=True`, base URLs, `SSL_CERT_FILE`, `Retry-After`, provider SSE) + `GroundedFinding` (`CodeSpan`) `verify_multi_span_grounding`
- **Task references:** TASK-122
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M66 — Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `verity discover` (`TargetStatus` state machine), `ExecutionBackend` protocol, `AcpExecutionBackend` (`agent-client-protocol`), `HeadlessCliBackend` (`pty` fallback + two-tier watchdog)
- **Task references:** TASK-123
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M67 — Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `MCPFingerprintRecord` Draft 2020-12 schema, normalized `PURL`/`repo_url`/`commit_sha`, OSV `aliases`/`related` hygiene, Sigstore Rekor coordinates, Git trailers & `validate-provenance.yml` (`v0.2.16`)
- **Task references:** TASK-124
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M68 — Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Per-record `MCPVULN-YYYY-NNNN.json` OSV v1.6.0 feed, deterministic `osv-records.zip` + `SHA256SUMS` release packaging, checksum-verified offline load & curated-list onboarding (`v0.2.16`)
- **Task references:** TASK-125
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M69 — Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `.github/PULL_REQUEST_TEMPLATE.md` neutral `owner/repo#123` guidance, closing-keyword ban, max link cap & `scripts/check_cross_refs.py` API guardrail in `.github/workflows/check-cross-refs.yml` (`v0.2.16`)
- **Task references:** TASK-126
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M70 — Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Verified `SHA256SUMS.txt` snapshot downloads & verbatim `RELEASE_DELTA.md` chaining (`scripts/format_upstream_delta.py`), `mcp-vulnerabilities` (`5b52b87`) & `mcp-fingerprints` sync concurrency/self-trigger isolation (`v0.2.18`)
- **Task references:** TASK-127
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M71 — Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `SECURITY.md`, `scripts/check_embargo.py` disclosure state machine (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`, `human_reviewed_by` & PVR preflight), `.github/workflows/embargo-guard.yml`, `docs/ecosystem/disclosure_templates.md`, `.github/ISSUE_TEMPLATE/`, `tests/unit/test_embargo_guard.py`
- **Task references:** TASK-128
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M72 — Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `.github/workflows/lint-mentions.yml` (`issue_comment`, `pull_request_review_comment`, `pull_request`, `approved-upstream-ping` bypass, `fingerprints/**/*.json` & `vulnerabilities/**/*.json` coverage), `scripts/lint_mentions.py`, `tests/unit/test_mention_linter.py`
- **Task references:** TASK-129
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M73 — External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Verified `2026-12-29`: `mcp-vulnerabilities` `v1.8.40` feed assets, `google/osv.dev` `#6111`/`#6213`/`#6269` → `GHSA` + `ossf/osv-schema#568` pivot, and `punkpeye` Glama / `wong2` `mcpservers.org/submit` manual owner steps in `docs/ecosystem/curated_lists.md`
- **Task references:** TASK-130
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M74 — Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Fix `.github/workflows/check-cross-refs.yml` (`pull_request_target` -> `pull_request` + `concurrency:`) and `.github/workflows/upstream-sync.yml` (4s merge-before-check-starts race), update `tests/unit/test_cross_repo_thread_linking.py` (cross-ref `verityredteam` `TASK-125-PRO`)
- **Task references:** TASK-131, TASK-125
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M75 — OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** End-to-end ingestion check of `mcp-vulnerabilities-osv.zip` / `osv-records.zip` via `osv-scanner` offline/feed mode in CI / `.github/workflows/e2e-containers.yml` + `tests/unit/test_osv_consumer_parity.py`
- **Task references:** TASK-132
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M76 — 15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Unwrap nested `command` dicts for Zed (`path`/`args`/`env`) & VS Code/Copilot (`command`/`args`/`env`), add Linux Claude Desktop + Windows Zed/Goose paths, include `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR`, add `tests/unit/test_config_scanner_parity.py`
- **Task references:** TASK-133
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M77 — SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** Block `exp.Subquery`, `exp.Select`, `exp.Case`, `exp.If`, and `SLEEP`/`PG_SLEEP`/`BENCHMARK` inside `exp.Order` clauses across all 7 SQL dialects (`rule_id=DISALLOW_ORDER_BY_SUBQUERY`), merged at `99ae9b6`, add `tests/unit/test_sql_guard_order_by.py`
- **Task references:** TASK-134
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

### M78 — Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`)

- **Phase:** Next-Gen SAST, UX & Supply-Chain Roadmap
- **Status:** Done
- **Scope:** `verityredteam-free` `v0.8.3` is already tagged & on PyPI; fix failing `verity-scan-action` run `52125895192` (`Check sarif output wiring` in `test_action.yml:120`), bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `action.yml:425`, run full parity sweep, and ship `v0.8.4` (incl. `903544e`, `0b1a2ac`) to unblock `verity-scan-action` sync release
- **Task references:** TASK-135
- **Verification:** `uv run pytest tests/ -q && uv run ruff check src tests`

## Customer Upgrade Guide

Upgrade the CLI distribution in place:

```bash
brew update && brew upgrade verity
```

Or upgrade via `pip`:

```bash
pip install --upgrade verity-redteam-core
```

Run the latest scanner without installing it:

```bash
uvx --from verity-redteam-core verity scan
```

After upgrading, re-run your CI gate with the same policy flags. The
rule ids are stable, so existing suppressions and baselines continue
to apply. New rules added in this window are additive: they never
reuse an existing id, so a green build only turns red when a genuine
new finding appears.
