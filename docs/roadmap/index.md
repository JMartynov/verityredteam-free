# Milestone Roadmap (M01-M78)

This roadmap is generated from `TASK_BOARD.md` by
`scripts/build_docs_portal.py`. It reflects the shipped milestones,
the active backlog, and the exact project item backing each task.

## Executive Overview

Verity Red Team evolved in six arcs. The first arc produced a
standalone, stdlib-only MCP server and a zero-Docker workstation
scanner — the minimum viable product that proves value in seconds.
The second arc hardened the open-core boundary, shipped the free CLI,
and published `0.2.0` to PyPI. The third arc closed every parity gap
that a customer could hit in the field: offline mode, SSE transport,
rug-pull detection, credential shapes, dialect-aware SQL guards, and
container-verified end-to-end scenarios. The fourth arc turns the
entire engineering record into a published documentation portal so
adoption no longer depends on reading the source tree. The fifth arc
aligns the product with reality: real-world Python AST rules, honest
Pro CLI/MCP gates, and Tier 1/2 homepage and README parity. The sixth
arc charts the next generation of the product: a unified `verity
scan` CLI with SBOM and drift reporting, a local web viewer,
interactive `init`/`fix` flows, opt-in semantic alignment, plugin
hooks, Sigstore-verified snapshots, multi-framework agent SAST, and
server reputation scoring.

The invariant across all six arcs is the runtime abstraction
barrier: core never imports enterprise code, and enterprise
capabilities register through the `verity.plugins` entry point.
Every milestone below respects that boundary, which is why the
free distribution stays small and auditable while the commercial
edition can layer additional detectors on top.

### Architectural Evolution

The roadmap reads as a sequence of separations of concerns, each of
which removed a class of coupling that would otherwise have blocked
the next phase.

1. **Runtime separation (M01-M06).** The plugin contract, the MCP
   server, the static screen, and the SQL AST guard were split into
   independently testable units behind typed dataclasses.
2. **Distribution separation (M07-M11).** The CLI surface, the
   zero-dependency packaging, and the PyPI release decoupled the
   engine from any particular checkout or container runtime.
3. **Environment separation (M12-M37).** Transports, offline mode,
   credential handling, and dialect awareness removed assumptions
   about network access, secret storage, and database vendor.
4. **Knowledge separation (M38).** The documentation portal and the
   task-to-docs pipeline decouple what the engine does from how a
   customer learns about it.
5. **Product realism (M39-M45).** Real-world Python AST rules, honest
   Pro CLI/MCP gates, and Tier 1/2 homepage and README parity keep
   the advertised capability identical to the shipped behaviour.
6. **Next-generation separation (M46-M53).** The unified `verity
   scan` CLI (SBOM and drift), local web viewer, interactive
   `init`/`fix`, opt-in semantic alignment, plugin hooks,
   Sigstore-verified snapshots, multi-framework agent SAST, and
   reputation scoring extend the engine without breaking it.

## Capability Evolution

```mermaid
flowchart LR
    subgraph P1["Foundation (M01-M06)"]
        F1["Plugin Core & MCP Server"]
        F2["Discovery & Static Screening"]
        F3["SQL AST Guard"]
        F4["uv Workspace Linkage"]
        F5["Free CLI & 4 Targets"]
        F6["CI/CD Readiness"]
    end
    subgraph P2["Open-Core Engine (M07-M11)"]
        E1["CLI Parity & Auditor Wiring"]
        E2["Empty-Container E2E"]
        E3["VHS Demo GIF"]
        E4["Customer README"]
        E5["v0.2.0 PyPI Release"]
    end
    subgraph P3["Hardening & Parity (M12-M37)"]
        H1["SSE & Streamable HTTP"]
        H2["Rug-Pull & Offline Mode"]
        H3["Credential & Dialect Hardening"]
        H4["Governance & Nightly E2E"]
    end
    subgraph P4["Documentation Portal (M38)"]
        D1["MkDocs Portal"]
        D2["Task-to-Docs Pipeline"]
    end
    subgraph P5["Feature Realism (M39-M45)"]
        R1["Python AST Realism"]
        R2["Honest Pro Gates"]
        R3["Homepage/README Parity"]
    end
    subgraph P6["Next-Gen Roadmap (M46-M53)"]
        N1["Unified scan CLI (SBOM & Drift)"]
        N2["Web Viewer & Interactive fix"]
        N3["Plugins, Sigstore & Reputation"]
    end
    P1 --> P2 --> P3 --> P4 --> P5 --> P6
```

## Phase Breakdown

### Phase 1 — Foundation (M01-M06)

Standalone core, deterministic static screening, SQL AST guard, workspace linkage, free CLI, and CI readiness.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M01 | Plugin Foundation & Core MCP Server | Done | Plugin protocols, entry points, stdlib JSON-RPC MCP server |
| M02 | Workstation Discovery & Static Screening | Done | 9-client scanner, 13-rule StaticRuleEvaluator, fingerprinting, OSV cache |
| M03 | Deterministic SQL AST Guard | Done | Cohesive 245-line `SqlSecurityGuard` (`sqlglot`), Pro Snowflake guard |
| M04 | Link `verity-pro` to `verity-core` via `uv` Workspace | Done | `[tool.uv.sources]`, `src/verity_pro/` packaging, remove duplicated core |
| M05 | Net-New Free CLI & 4 In-Memory Synthetic Targets | Done | `verity scan`, `test --demo`, `serve`, Rich tables, 4 zero-Docker targets |
| M06 | CI/CD & Launch Readiness | Done | Multi-platform GitHub Actions matrix, `uv build` wheel, Pro regression |

### Phase 2 — v0.2.0 Open-Core Engine (M07-M11)

Parity fixes, ground-zero container verification, reproducible demo media, customer documentation, and the PyPI release.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M07 | CLI Parity, `ConsolidatedSecurityAuditor` Wiring & YAML Config Support | Done | Wire secret scrubbing, shell wrappers, OSV CVEs & YAML parsing into `verity scan` |
| M08 | Ground-Zero Empty-Container E2E Customer Verification Suite | Done | Clean-room Docker matrix (`wheel`/`pypi`), real + fixture MCP targets, 6 scenarios |
| M09 | Dynamic, Narrow Terminal Screencast GIF (Charmbracelet VHS in Docker) | Done | Reproducible VHS `.tape` (`~860x440`), 4 live scenes, `gifsicle`-optimized `demo.gif` |
| M10 | Customer-Focused `README.md` Restructure & CLI Documentation Parity Test | Done | Pain-point-first README with container-verified outputs, `demo.gif`, CI parity test |
| M11 | Credential Detection Hardening, Packaging/Display Polish & `v0.2.0` PyPI Release | Done | DSN & value-pattern secret checks, SPDX license, `Rule` `no_wrap=True`, `v0.2.0` publish + live PyPI E2E |

### Phase 3 — Hardening & Parity (M12-M37)

Transport, detection, offline, credential, dialect, governance, and distribution hardening driven by real customer scenarios.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M12 | Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support | Done | Incremental SSE frame parser, Streamable HTTP `mcp-session-id`, legacy SSE endpoint, unit tests & real `FastMCP` E2E |
| M13 | Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI | Done | `detect_rug_pull` MCP action, `verity test --save-baseline`/`--baseline`, unit tests & mutable server E2E |
| M14 | True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support | Done | Zero-socket `VERITY_OFFLINE` across `data_fetcher`/matchers, expired-cache/baseline, unit tests & `--network none` E2E |
| M15 | Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version | Done | Return `None` for unpinned version, emit `SEC-STATIC-UNPINNED-PACKAGE`, unit tests & real `mcp-remote` E2E |
| M16 | Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values | Done | Shared credential pattern registry, extended key names, full scrubbing, unit tests & container E2E |
| M17 | Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support) | Done | Pass `read=dialect` (default `postgres`), expose `--dialect` on `verity test --sql` & `verity_database_guard`, unit tests & SQLite/MySQL E2E |
| M18 | Sync SARIF Exporter Driver Version with `verity.__version__` | Done | Replace hardcoded `"0.1.0"` in `_stdlib_sarif_exporter` with `verity.__version__`, unit tests & container SARIF E2E |
| M19 | Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing | Done | Expose `--live-probe` on `verity scan`, thread into `auditor.audit_server()`, isolate dead servers, unit tests & container E2E |
| M20 | Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard | Done | Add 4-badge Hero row above tagline in `README.md`, doc parity guard & wheel metadata container check |
| M21 | Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output | Done | Sync two ellipsized README tables to snapshots `01`/`02`, run full `verity test --demo` in Scene 4, re-record `demo.gif` & parity tests |
| M22 | Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger | Done | Guard `.github/workflows/workflow.yaml` duplicate PyPI upload, publish `v0.2.0` GitHub Release notes, workflow unit test & PyPI E2E |
| M23 | Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md` | Done | Make PyPI primary install path, move source build into `<details>`, add parity test & cold PyPI container check |
| M24 | Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing | Done | Add `DATABASE_URL` DSN + safe twin, `CUSTOM_FIELD=sk-…` leak assertions, and live DVMCP `verity test --command` probing |
| M25 | Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml` | Done | Add nightly `0 4 * * *` cron trigger to `e2e-containers.yml` and workflow hygiene unit test |
| M26 | Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows | Done | Upgrade `actions/checkout` and `astral-sh/setup-uv` to Node-24-ready versions across all 4 workflows + unit test |
| M27 | Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi` | Done | Guard `uv build` behind `INSTALL_SOURCE=wheel`, clean stale wheels, unit test & dual-mode container E2E |
| M28 | Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard | Done | Replace `verity-core` with `verity-redteam-core` in `AGENTS.md` and extend `test_no_stale_package_references` |
| M29 | Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`) | Done | Harvest `PVTI_…` item IDs via `gh project item-list 5`, backfill `M1`–`M11` rows/sections, add dynamic parity guard |
| M30 | `uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`) | Done | Dual `verity`/`verity-redteam-core` entrypoints, `-V`/`--version`, `[project.urls]`, `generate_homebrew_formula.py`, live `JMartynov/homebrew-tap` (`v0.2.2`) |
| M31 | CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`) | Done | Stdlib `verity.baseline` (`paths`, `fingerprint`, `ignore`, `inline`, `store`), `--fail-on-severity`, multi-file `--path`, MCP parity (`--format sarif` Pro-gated per `M40`) |
| M32 | Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`) | Done | `.pre-commit-hooks.yaml` (`verity-scan`, `verity-scan-configs`, `verity-scan-uvx`), `action.yml`, `.github/workflows/test_action.yml`, README/portal docs, live `JMartynov/verity-scan-action@v1` (`v0.2.3`) |
| M33 | TypeScript / JavaScript MCP SAST Scanner (`TASK-90`) | Done | Polyglot `.ts`/`.tsx`/`.js`/`.mjs` discovery in `McpAstScannerEngine`, `typescript_ast.py`, 5 `VERITY-AST-TS-*` sink rules, UCP/StaticRule wiring (`v0.2.5`) |
| M34 | Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`) | Done | `InstructionFileScanner` (6 formats), `ToxicFlowAnalyzer` lethal-trifecta correlation (`VERITY-TOXIC-FLOW-*`), `--skills` / `--toxic-flows` (`v0.2.6`) |
| M35 | Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`) | Done | `DiscoveredServerConfig.headers` (redacted `header_keys`), `--header`/`--bearer-token`, `--identify-as`, differential `--detect-bait-and-switch` (`v0.2.7`) |
| M36 | ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`) | Done | Explicit ANSI/BiDi/Tag/zero-width `StaticRuleEvaluator` rules, `VERITY-UCP-UNICODE-ANOMALY` wiring, `--visualize-ansi-codes` (`v0.2.8`) |
| M37 | MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`) | Done | Expose `verify_physical_database` / `generate_safe_parameterized_query` in `schemas.py`, `DualPathRouter` + `next_recommended_actions`, `--unified-only` (`v0.2.9`) |

### Phase 4 — Customer Documentation Portal (M38)

MkDocs Material portal plus the automated task-to-docs pipeline.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M38 | Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`) | Done | MkDocs Material portal (`mkdocs.yml`), 10 deep guides/catalogs, `scripts/build_docs_portal.py`, GitHub Pages workflow |

### Phase 5 — Feature Realism & Product Alignment (M39-M45)

Real-world Python AST rules, honest Pro CLI/MCP gates, Tier 1/2 homepage and README parity, and Pro feature showcase.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M39 | Python AST Real-World Rules & Import Aliases (`TASK-102`) | Done | Alias resolution in `visit_Call` plus real def-use CWE-22 / CWE-89 / CWE-862 rules in `src/verity/scanner/python_ast.py` |
| M40 | Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`) | Done | `_pro_plugin_available()` SARIF gate (`PRO_FEATURE_REQUIRED`, exit code `2`) and real `line_number` / `uri` in `src/verity/cli.py` |
| M41 | Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`) | Done | Tier 1 / Tier 2 homepage, single auxiliary appendix, and runtime-registry parity (`STATIC_RULE_IDS`, `AST_RULE_IDS`, `TARGET_SLUGS`, `MCP_TOOL_NAMES`) |
| M42 | Pro Features Showcase & Comparison Docs in Free (`TASK-107`) | Done | `docs/pro/enterprise_features.md`, Free vs Pro matrix, `PRO_FEATURE_REQUIRED` contract |
| M43 | Free MCP Database Guard Pro Gating (`TASK-109-FREE`) | Done | `PRO_FEATURE_REQUIRED` gate for `validate_nosql_filter` and `enforce_volume_policy` in `src/verity/mcp_server/handlers/database_guard.py` |
| M44 | Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`) | Done | Destructive-verb blocking in `readonly_guard.py` and formula de-hardcoding in `dual_path_router.py` |
| M45 | Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`) | Done | `README.md` Tier 1 / Tier 2 focus, Pro showcase, and registry / badge parity |

### Phase 6 — Next-Gen SAST, UX & Supply-Chain Roadmap (M46-M53)

Unified verity scan CLI (SBOM & drift), local web viewer, interactive init/fix, opt-in semantic alignment, plugin hooks, snapshot Sigstore verification, multi-framework agent SAST, and reputation scoring.

| Milestone | Title | Status | Focus |
| --- | --- | --- | --- |
| M46 | Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`) | Done | 17-client discovery with JSONC, composable `--scanners`, offline BK-Tree typosquat, conflicts, reachability, OWASP scorecards, CycloneDX/SPDX SBOM, inventory drift, MCP parity (`v0.2.2`) |
| M47 | Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`) | Done | Interactive loopback HTTP+SSE control center, Hero Quick-Launch & 6 full-feature views, 4-layer DNS-rebinding/CSP/token security, `activity.py` 1-line logger, secret-scrubbed indexer, `ViewerRegistry` |
| M48 | Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`) | Done | Lossless `JsoncPatcher`, `AtomicBackupManager` rollback, `verity init` wizard & `verity fix` dry-run/write config remediation (`v0.2.10`) |
| M49 | Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`) | Done | Wire `DualPathRouter` in `auditor.py`, fix `TEMPLATE_INDICATORS`, pure-stdlib `semantic_assist.py` with exact `evidence_span` guard, `--llm-assist` (`v0.2.11`) |
| M50 | Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`) | Done | `set_autofix_provider`/`set_explain_provider`, `synthesize_verified_patch`/`explain_finding_context` schemas, `PRO_FEATURE_REQUIRED` gates (`v0.2.12`) |
| M51 | Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`) | Done | 6,643 passports + 934 OSV vulns bundled sync, Sigstore/manifest verification in `data_fetcher.py`, dedup `StaticConfigScanner` (`v0.2.13`) |
| M52 | Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`) | Done | `agent_common.py`, `langchain_ast.py`, `crewai_ast.py`, `autogen_ast.py` visitors + optional `yara_engine.py` graceful fallback (`v0.2.14`) |
| M53 | Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`) | Done | Opt-in `ReputationScorer` (0-100) on `DualPathRouter` Path B, `--min-reputation-score` CLI flag, `VERITY_OFFLINE=1` neutral fallback (`v0.2.15`) |
| M54 | GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`) | Done | Fix `homebrew-tap.yml` fallback/`--from-lock`/`ruby -c`/`HOMEBREW_TAP_TOKEN` preflight, GitHub Release assets + post-publish PyPI E2E in `workflow.yaml`, add `upstream-sync.yml` |
| M55 | CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`) | Done | Dynamic workflow discovery in `test_workflow_hygiene.py`, dynamic `VERITY_VERSION` across E2E Dockerfiles & parity tests, `scripts` ruff + portal PR check |
| M56 | Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`) | Done | Remove SARIF Pro gate in `cli.py`, `viewer/actions.py`, `findings.js`, `action.yml`; preserve `artifactLocation.uri`, `region.startLine`, `verity.__version__` |
| M57 | Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`) | Done | Always-on 4-layer ANSI/BiDi/tag/zero-width escaping (`<=240` chars), `evidence.escaped_snippet`, `<untrusted_evidence nonce="...">`, TTY-only `--visualize-ansi-codes`, pure JSON/SARIF `stdout` (`v0.6.0`, commits `699d799`, `db3952b`) |
| M58 | LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`) | Done | Top-level `schema_version: "1.0"`, `status`, `exit_code`, `command_succeeded: true` on exit 0/1, 6 `ERR_*` codes + `next_action`, `--compliance` `control_matrix` in `sbom.py` & Markdown (commit `75b9ba7`) |
| M59 | Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`) | Done | Default 3 read-only tools (`verity_scan`, `verity_policy_check`, `verity_remediate_preview`) + 2 prompts, `--legacy-tools`/`--profile db`, omit unlicensed Pro tools (`retryable: false`), `stdio` default |
| M60 | JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`) | Done | `verity mcp install`/`rollback`, `--scope project`/`user`, `tokenize_jsonc` + `AtomicBackupManager`, `resolve_durable_mcp_command`, client-aware `--dry-run`-default `verity fix` |
| M61 | Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`) | Done | Zero-init defaults + `.verity/` `.gitignore` hint, project-scoped `MultiClientConfigScanner` (`--global` opt-in, `stale_config`), loopback `info`/`low` tuning |
| M62 | Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`) | Done | `!sys.stdin.isatty()` / `--yes` non-blocking init, injection-safe `.agents/skills/verity-security/SKILL.md` (`--no-skill`), `--update-agents-md` opt-in |
| M63 | `verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`) | Done | Validate configs, `SKILL.md`, durable MCP GUI spawnability, Ollama `/api/tags` (`250 ms`), non-secret auth refs, cached probes (`<300 ms`), `--check-keychain`, `--smoke` |
| M64 | Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`) | Done | `StdioDiscoveryTransport` shell denylist, stripped env + isolated `TMPDIR`/`HOME`, `1 MiB`/`10s`/`os.killpg`, `sandbox-exec`/`bwrap`, `verity lock` + canonical `tool_sha256` drift |
| M65 | Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`) | Done | `httpx` (`trust_env=True`, base URLs, `SSL_CERT_FILE`, `Retry-After`, provider SSE) + `GroundedFinding` (`CodeSpan`) `verify_multi_span_grounding` |
| M66 | Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`) | Done | `verity discover` (`TargetStatus` state machine), `ExecutionBackend` protocol, `AcpExecutionBackend` (`agent-client-protocol`), `HeadlessCliBackend` (`pty` fallback + two-tier watchdog) |
| M67 | Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`) | Done | `MCPFingerprintRecord` Draft 2020-12 schema, normalized `PURL`/`repo_url`/`commit_sha`, OSV `aliases`/`related` hygiene, Sigstore Rekor coordinates, Git trailers & `validate-provenance.yml` (`v0.2.16`) |
| M68 | Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`) | Done | Per-record `MCPVULN-YYYY-NNNN.json` OSV v1.6.0 feed, deterministic `osv-records.zip` + `SHA256SUMS` release packaging, checksum-verified offline load & curated-list onboarding (`v0.2.16`) |
| M69 | Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`) | Done | `.github/PULL_REQUEST_TEMPLATE.md` neutral `owner/repo#123` guidance, closing-keyword ban, max link cap & `scripts/check_cross_refs.py` API guardrail in `.github/workflows/check-cross-refs.yml` (`v0.2.16`) |
| M70 | Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`) | Done | Verified `SHA256SUMS.txt` snapshot downloads & verbatim `RELEASE_DELTA.md` chaining (`scripts/format_upstream_delta.py`), `mcp-vulnerabilities` (`5b52b87`) & `mcp-fingerprints` sync concurrency/self-trigger isolation (`v0.2.18`) |
| M71 | Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`) | Done | `SECURITY.md`, `scripts/check_embargo.py` disclosure state machine (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`, `human_reviewed_by` & PVR preflight), `.github/workflows/embargo-guard.yml`, `docs/ecosystem/disclosure_templates.md`, `.github/ISSUE_TEMPLATE/`, `tests/unit/test_embargo_guard.py` |
| M72 | Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`) | Done | `.github/workflows/lint-mentions.yml` (`issue_comment`, `pull_request_review_comment`, `pull_request`, `approved-upstream-ping` bypass, `fingerprints/**/*.json` & `vulnerabilities/**/*.json` coverage), `scripts/lint_mentions.py`, `tests/unit/test_mention_linter.py` |
| M73 | External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`) | Done | Verified `2026-12-29`: `mcp-vulnerabilities` `v1.8.40` feed assets, `google/osv.dev` `#6111`/`#6213`/`#6269` → `GHSA` + `ossf/osv-schema#568` pivot, and `punkpeye` Glama / `wong2` `mcpservers.org/submit` manual owner steps in `docs/ecosystem/curated_lists.md` |
| M74 | Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`) | Done | Fix `.github/workflows/check-cross-refs.yml` (`pull_request_target` -> `pull_request` + `concurrency:`) and `.github/workflows/upstream-sync.yml` (4s merge-before-check-starts race), update `tests/unit/test_cross_repo_thread_linking.py` (cross-ref `verityredteam` `TASK-125-PRO`) |
| M75 | OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`) | Done | End-to-end ingestion check of `mcp-vulnerabilities-osv.zip` / `osv-records.zip` via `osv-scanner` offline/feed mode in CI / `.github/workflows/e2e-containers.yml` + `tests/unit/test_osv_consumer_parity.py` |
| M76 | 15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`) | Done | Unwrap nested `command` dicts for Zed (`path`/`args`/`env`) & VS Code/Copilot (`command`/`args`/`env`), add Linux Claude Desktop + Windows Zed/Goose paths, include `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR`, add `tests/unit/test_config_scanner_parity.py` |
| M77 | SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`) | Done | Block `exp.Subquery`, `exp.Select`, `exp.Case`, `exp.If`, and `SLEEP`/`PG_SLEEP`/`BENCHMARK` inside `exp.Order` clauses across all 7 SQL dialects (`rule_id=DISALLOW_ORDER_BY_SUBQUERY`), merged at `99ae9b6`, add `tests/unit/test_sql_guard_order_by.py` |
| M78 | Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`) | Done | `verityredteam-free` `v0.8.3` is already tagged & on PyPI; fix failing `verity-scan-action` run `52125895192` (`Check sarif output wiring` in `test_action.yml:120`), bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `action.yml:425`, run full parity sweep, and ship `v0.8.4` (incl. `903544e`, `0b1a2ac`) to unblock `verity-scan-action` sync release |

## Milestone Table (M01-M78)

| # | Title | Phase | Status | Project Item | Spec |
| --- | --- | --- | --- | --- | --- |
| M01 | Plugin Foundation & Core MCP Server | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ99Q` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M02 | Workstation Discovery & Static Screening | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ-AE` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M03 | Deterministic SQL AST Guard | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ-DA` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M04 | Link `verity-pro` to `verity-core` via `uv` Workspace | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ-Gg` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M05 | Net-New Free CLI & 4 In-Memory Synthetic Targets | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ-I8` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M06 | CI/CD & Launch Readiness | Foundation | Done | `PVTI_lAHOD-xmQM4Br351zhJQ-Mo` | [TASK_BOARD.md](https://github.com/JMartynov/verityredteam-free/blob/main/TASK_BOARD.md) |
| M07 | CLI Parity, `ConsolidatedSecurityAuditor` Wiring & YAML Config Support | v0.2.0 Open-Core Engine | Done | `PVTI_lAHOD-xmQM4Br351zhKMCKw` | [M7_cli_parity_and_auditor_wiring.md](../tasks/M7_cli_parity_and_auditor_wiring.md) |
| M08 | Ground-Zero Empty-Container E2E Customer Verification Suite | v0.2.0 Open-Core Engine | Done | `PVTI_lAHOD-xmQM4Br351zhKMCQA` | [M8_empty_container_e2e_verification.md](../tasks/M8_empty_container_e2e_verification.md) |
| M09 | Dynamic, Narrow Terminal Screencast GIF (Charmbracelet VHS in Docker) | v0.2.0 Open-Core Engine | Done | `PVTI_lAHOD-xmQM4Br351zhKMCU4` | [M9_dynamic_narrow_demo_gif.md](../tasks/M9_dynamic_narrow_demo_gif.md) |
| M10 | Customer-Focused `README.md` Restructure & CLI Documentation Parity Test | v0.2.0 Open-Core Engine | Done | `PVTI_lAHOD-xmQM4Br351zhKMCYw` | [M10_customer_readme_restructure_and_parity.md](../tasks/M10_customer_readme_restructure_and_parity.md) |
| M11 | Credential Detection Hardening, Packaging/Display Polish & `v0.2.0` PyPI Release | v0.2.0 Open-Core Engine | Done | `PVTI_lAHOD-xmQM4Br351zhKNnNg` | [M11_credential_hardening_polish_and_v020_release.md](../tasks/M11_credential_hardening_polish_and_v020_release.md) |
| M12 | Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKPNQ0` | [M12_streaming_sse_streamable_http_transport.md](../tasks/M12_streaming_sse_streamable_http_transport.md) |
| M13 | Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKPQE0` | [M13_expose_ucp_rug_pull_detection.md](../tasks/M13_expose_ucp_rug_pull_detection.md) |
| M14 | True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKPSWU` | [M14_true_offline_airgapped_mode.md](../tasks/M14_true_offline_airgapped_mode.md) |
| M15 | Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKPUAU` | [M15_unpinned_mcp_package_detection.md](../tasks/M15_unpinned_mcp_package_detection.md) |
| M16 | Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKPito` | [M16_cloud_credential_pattern_detection.md](../tasks/M16_cloud_credential_pattern_detection.md) |
| M17 | Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQV5Y` | [M17_dialect_aware_sql_security_guard.md](../tasks/M17_dialect_aware_sql_security_guard.md) |
| M18 | Sync SARIF Exporter Driver Version with `verity.__version__` | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWdQ` | [M18_sarif_driver_version_sync.md](../tasks/M18_sarif_driver_version_sync.md) |
| M19 | Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWho` | [M19_scan_live_probe_flag.md](../tasks/M19_scan_live_probe_flag.md) |
| M20 | Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWlY` | [M20_readme_hero_badges.md](../tasks/M20_readme_hero_badges.md) |
| M21 | Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWqY` | [M21_sync_demo_gif_and_readme_tables.md](../tasks/M21_sync_demo_gif_and_readme_tables.md) |
| M22 | Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWuQ` | [M22_github_release_v020_and_workflow_guard.md](../tasks/M22_github_release_v020_and_workflow_guard.md) |
| M23 | Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md` | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQWx4` | [M23_remove_stale_pypi_caveat.md](../tasks/M23_remove_stale_pypi_caveat.md) |
| M24 | Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQW1E` | [M24_container_e2e_dsn_and_live_dvmcp.md](../tasks/M24_container_e2e_dsn_and_live_dvmcp.md) |
| M25 | Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml` | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQW4w` | [M25_nightly_e2e_containers_cron.md](../tasks/M25_nightly_e2e_containers_cron.md) |
| M26 | Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQW9A` | [M26_upgrade_github_actions_pins.md](../tasks/M26_upgrade_github_actions_pins.md) |
| M27 | Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi` | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQXBQ` | [M27_guard_uv_build_in_run_e2e.md](../tasks/M27_guard_uv_build_in_run_e2e.md) |
| M28 | Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQXFA` | [M28_fix_agents_md_retired_package_name.md](../tasks/M28_fix_agents_md_retired_package_name.md) |
| M29 | Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhKQXJA` | [M29_exact_task_board_project_links.md](../tasks/M29_exact_task_board_project_links.md) |
| M30 | `uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPUU` | [M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md](../tasks/M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md) |
| M31 | CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPYA` | [M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md](../tasks/M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md) |
| M32 | Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPcI` | [M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md](../tasks/M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md) |
| M33 | TypeScript / JavaScript MCP SAST Scanner (`TASK-90`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPfA` | [M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md](../tasks/M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md) |
| M34 | Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPjE` | [M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md](../tasks/M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md) |
| M35 | Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPm8` | [M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md](../tasks/M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md) |
| M36 | ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPrY` | [M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md](../tasks/M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md) |
| M37 | MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`) | Hardening & Parity | Done | `PVTI_lAHOD-xmQM4Br351zhLJPuo` | [M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md](../tasks/M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md) |
| M38 | Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`) | Customer Documentation Portal | Done | `PVTI_lAHOD-xmQM4Br351zhLOM2U` | [M38_web_documentation_portal_and_task_publisher.md](../tasks/M38_web_documentation_portal_and_task_publisher.md) |
| M39 | Python AST Real-World Rules & Import Aliases (`TASK-102`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvl0M` | [M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md](../tasks/M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md) |
| M40 | Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvmAQ` | [M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md](../tasks/M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md) |
| M41 | Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvmDo` | [M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md](../tasks/M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md) |
| M42 | Pro Features Showcase & Comparison Docs in Free (`TASK-107`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvmsE` | [M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md](../tasks/M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md) |
| M43 | Free MCP Database Guard Pro Gating (`TASK-109-FREE`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvm_M` | [M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md](../tasks/M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md) |
| M44 | Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvmgk` | [M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md](../tasks/M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md) |
| M45 | Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`) | Feature Realism & Product Alignment | Done | `PVTI_lAHOD-xmQM4Br351zhLvnMQ` | [M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md](../tasks/M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md) |
| M46 | Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjAI` | [M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md](../tasks/M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md) |
| M47 | Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjFQ` | [M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md](../tasks/M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md) |
| M48 | Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjKw` | [M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md](../tasks/M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md) |
| M49 | Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjOY` | [M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md](../tasks/M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md) |
| M50 | Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjTI` | [M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md](../tasks/M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md) |
| M51 | Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjXY` | [M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md](../tasks/M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md) |
| M52 | Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjcE` | [M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md](../tasks/M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md) |
| M53 | Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMEjic` | [M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md](../tasks/M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md) |
| M54 | GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMX-Sc` | [M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md](../tasks/M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md) |
| M55 | CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhMX-Wo` | [M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md](../tasks/M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md) |
| M56 | Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMCxo` | [M56_TASK_113_FREE_SARIF_V210_CORE.md](../tasks/M56_TASK_113_FREE_SARIF_V210_CORE.md) |
| M57 | Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMC6k` | [M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md](../tasks/M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md) |
| M58 | LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDCM` | [M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md](../tasks/M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md) |
| M59 | Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDLg` | [M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md](../tasks/M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md) |
| M60 | JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDUc` | [M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md](../tasks/M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md) |
| M61 | Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDbs` | [M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md](../tasks/M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md) |
| M62 | Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDk4` | [M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md](../tasks/M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md) |
| M63 | `verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMDt4` | [M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md](../tasks/M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md) |
| M64 | Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMD30` | [M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md](../tasks/M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md) |
| M65 | Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMEAw` | [M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md](../tasks/M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md) |
| M66 | Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOMELc` | [M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md](../tasks/M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md) |
| M67 | Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOlHDs` | [M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md](../tasks/M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md) |
| M68 | Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOlHFU` | [M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md](../tasks/M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md) |
| M69 | Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhOlHGo` | [M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md](../tasks/M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md) |
| M70 | Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPOKnY` | [M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md](../tasks/M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md) |
| M71 | Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPiHls` | [M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md](../tasks/M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md) |
| M72 | Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPiHqs` | [M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md](../tasks/M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md) |
| M73 | External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPiHwM` | [M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md](../tasks/M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md) |
| M74 | Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPiH1s` | [M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md](../tasks/M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md) |
| M75 | OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhPiH6U` | [M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md](../tasks/M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md) |
| M76 | 15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhQpz-s` | [M76_15_client_mcp_config_parity.md](../tasks/M76_15_client_mcp_config_parity.md) |
| M77 | SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhTclzc` | [M77_sql_guard_order_by_hardening.md](../tasks/M77_sql_guard_order_by_hardening.md) |
| M78 | Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`) | Next-Gen SAST, UX & Supply-Chain Roadmap | Done | `PVTI_lAHOD-xmQM4Br351zhVkt3Q` | [M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md](../tasks/M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md) |

## Documentation Guide

Every page below is hand-authored and published through MkDocs
Material. The generator never overwrites them; it only owns the
three generated pages linked at the end of this list.

### Getting started

- [Documentation home](../index.md): the portal landing page and
  the shortest path to a first scan.
- [Installation](../getting-started/installation.md): pip, uvx,
  and source-checkout install paths.
- [Quickstart](../getting-started/quickstart.md): scan a real MCP
  config in under two minutes.

### Reference

- [CLI reference](../cli/reference.md): every command, flag, and
  exit code, including `--fail-on-findings`.
- [Rule catalog (33 rules)](../rules/catalog.md): the full rule
  catalog generated from the live engine.
- [SQL Security Guard](../guards/sql-security-guard.md): the
  dialect-aware SQL AST guard and its suppression model.

### Operating Verity

- [MCP server & IDEs](../mcp/server-and-ides.md): run the server
  over stdio, SSE, or streamable HTTP and wire it into an IDE.
- [Extensibility & plugins](../extensibility.md): the custom rule
  and `verity.plugins` entry-point contract.
- [Task changelog](../changelog/tasks.md): the per-task engineering
  ledger and customer upgrade guide.
