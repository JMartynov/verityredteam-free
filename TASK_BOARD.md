# Verity RedTeam Free — Engineering Task Board

> **Project**: Verity RedTeam (Free / Open-Core Edition)  
> **GitHub Project Board**: [Project #5: Verity RedTeam Free Task Board](https://github.com/users/JMartynov/projects/5)  
> **Target Repository (Free Core)**: [`/Users/ivan/Project/3t.tools.intellij/verityredteam-free`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam-free) (`JMartynov/verityredteam-free`)  
> **Source Repository (Enterprise Pro)**: [`/Users/ivan/Project/3t.tools.intellij/verityredteam`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam)  
> **Status**: Shipped — Wave 1 (`M1`–`M6`), Wave 2 (`M7`–`M11`), Runtime Hardening (`M12`–`M29`), Distribution (`M30`), CI & Brownfield Baselines (`M31`), GitHub Action & Pre-Commit (`M32`), TypeScript/JS MCP SAST (`M33`), Agent Skill Scanner & Toxic Flows (`M34`), Authenticated Remote Probing & Bait-and-Switch (`M35`), ANSI Terminal & Unicode Deception (`M36`), MCP Schema-Handler Drift & Structured Agent Guidance (`M37`), Docs Portal (`M38`), Realism (`M39`–`M45`), Unified Scan CLI (`M46`), Local Web Viewer (`M47`), Interactive Onboarding & Safe Config Fix (`M48`), Opt-In LLM Semantic Alignment (`M49`), Pro Autofix/Explain Hooks (`M50`), Bundled Snapshot Sync, Sigstore & Dedup (`M51`), Multi-Framework Agent SAST & Optional YARA (`M52`), Pre-Boot Reputation Scoring (`M53`), CI/Release Automation (`M54`–`M55`), Upstream Attribution Wave (`M67`–`M70`), Sync PR Startup Failure Fix (`M74`), 15-Client MCP Config Parity (`M76`), SqlSecurityGuard ORDER BY AST Hardening (`M77`), External Curated List & OSV.dev Findings (`M73`), Action SARIF Wiring & `v0.8.4` Release (`M78`) [78 / 78 Done]  
> **Target Baseline**: `v0.1.0` (`M1`–`M6`) / `v0.2.0` (`M7`–`M11`) / `v0.2.1` (`M12`–`M29`, `M38`–`M45`) / `v0.2.2` (`M30`, `M31`, `M46`) / `v0.2.3` (`M32`, `M54`, `M55` — `verity-redteam-core==0.2.3` & `JMartynov/verity-scan-action@v1`) / `v0.2.4` (`M47` — `verity-redteam-core==0.2.4`) / `v0.2.5` (`M33` — `verity-redteam-core==0.2.5`) / `v0.2.6` (`M34` — `verity-redteam-core==0.2.6`) / `v0.2.7` (`M35` — `verity-redteam-core==0.2.7`) / `v0.2.8` (`M36` — `verity-redteam-core==0.2.8`) / `v0.2.9` (`M37` — `verity-redteam-core==0.2.9`) / `v0.2.10` (`M48` — `verity-redteam-core==0.2.10`) / `v0.2.11` (`M49` — `verity-redteam-core==0.2.11`) / `v0.2.12` (`M50` — `verity-redteam-core==0.2.12`) / `v0.2.13` (`M51` — `verity-redteam-core==0.2.13`) / `v0.2.14` (`M52` — `verity-redteam-core==0.2.14`) / `v0.2.15` (`M53` — `verity-redteam-core==0.2.15`) / `v0.2.16` (`M67`–`M69` — `verity-redteam-core==0.2.16`) / `v0.2.17` (`verity-redteam-core==0.2.17`) / `v0.2.18` (`M70` — `verity-redteam-core==0.2.18`) / `v0.2.19` (`M76` — `verity-redteam-core==0.2.19`) / `v0.3.0`–`v0.5.0` (see shipped summary below; `v0.5.1` `fe8f39f` and `v0.5.2` `1c1b6ac` tagged)  
> **Verification Suite**: `uv run pytest tests/` (`933+ passed, 1 skipped`), `uv run ruff check src tests scripts`, `uv run mkdocs build --strict`  
> **Architecture Plan**: [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md)  
> **Verification Plan**: [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md)  

---

## 🗺️ High-Level Roadmap & Delivery Pipeline

```mermaid
flowchart TD
    subgraph Phase1["Phase 1: Architecture & Decoupling"]
        M1["M1: Plugin Foundation & Core MCP Server<br/>(Decouple Pro imports, plugin_loader, stdlib JSON-RPC)"]
    end

    subgraph Phase2["Phase 2: Core Engine Migration"]
        M2["M2: Workstation Discovery & Static Screening<br/>(9 clients, 13 rules &lt;0.2ms, O(1) fingerprinting, OSV CVEs)"]
        M3["M3: Deterministic SQL AST Guard<br/>(245-line SqlSecurityGuard intact, Snowflake in Pro)"]
    end

    subgraph Phase3["Phase 3: Workspace Linkage & DX"]
        M4["M4: Link verity-pro to verity-core via uv Workspace<br/>(Single-source core, src/verity_pro/, zero duplicates)"]
        M5["M5: Net-New Free CLI &amp; 4 In-Memory Targets<br/>(uvx verity scan, verity test --demo, Rich formatters)"]
    end

    subgraph Phase4["Phase 4: Release Readiness"]
        M6["M6: CI/CD &amp; Launch Readiness<br/>(GitHub Actions matrix, wheel build, multi-tier regression)"]
    end

    subgraph Phase5["Phase 5: Customer Experience &amp; Ground-Zero Verification"]
        M7["M7: CLI Parity, Auditor Wiring &amp; YAML Configs<br/>(Secret scrubbing, shell wrappers, OSV CVEs, YAML)"]
        M8["M8: Empty-Container E2E Verification Suite<br/>(Wheel/PyPI install, real + fixture MCP targets)"]
        M9["M9: Dynamic Narrow Screencast GIF<br/>(VHS in Docker, ~860x440, 4 live scenarios)"]
        M10["M10: Customer-Focused README &amp; Parity Guard<br/>(6 pain points, verified outputs, CI doc parity)"]
        M11["M11: Credential Hardening, Polish &amp; v0.2.0 PyPI<br/>(DSN + value secrets, SPDX license, no_wrap, live PyPI)"]
        M12["M12: Real Streaming SSE &amp; Streamable HTTP Transport<br/>(text/event-stream, mcp-session-id, FastMCP E2E)"]
        M13["M13: Expose UCP Rug-Pull Detection<br/>(verity_security_scan action, --baseline CLI, mutable server E2E)"]
        M14["M14: True End-to-End VERITY_OFFLINE &amp; Air-Gapped Mode<br/>(Zero sockets in offline, expired-cache/baseline, --network none E2E)"]
        M15["M15: Flag Unpinned MCP Packages<br/>(SEC-STATIC-UNPINNED-PACKAGE, no guessed version, real npm E2E)"]
        M16["M16: Detect AWS / PEM / Cloud Tokens in Config Values<br/>(Shared credential registry, scrubbing, container E2E)"]
        M17["M17: Dialect-Aware SqlSecurityGuard<br/>(read=dialect, --dialect CLI &amp; verity_database_guard)"]
        M18["M18: Sync SARIF Driver Version with verity.__version__<br/>(Replace hardcoded 0.1.0, container SARIF E2E)"]
        M19["M19: Opt-In --live-probe Flag on verity scan<br/>(Fleet-wide live capability &amp; schema auditing)"]
        M20["M20: Add README.md Hero Badge Row<br/>(PyPI, Python 3.12+, Apache-2.0, CI &amp; parity guard)"]
        M21["M21: Sync README Tables, demo.tape Scene 4 &amp; demo.gif<br/>(Un-ellipsized v0.2.0 snapshots &amp; 4-target demo GIF)"]
        M22["M22: GitHub Release for v0.2.0 &amp; Workflow Guard<br/>(Guard duplicate PyPI trigger, publish v0.2.0 notes)"]
        M23["M23: Remove Stale 'Not Yet on PyPI' Caveat<br/>(Direct PyPI quickstart, collapsible source build)"]
        M24["M24: Container E2E for DSN, CUSTOM_FIELD &amp; Live DVMCP<br/>(DATABASE_URL DSN, sk- leak checks, live DVMCP stdio)"]
        M25["M25: Nightly schedule Trigger on e2e-containers.yml<br/>(cron 0 4 * * * upstream drift detection)"]
        M26["M26: Upgrade actions/checkout &amp; setup-uv Pins<br/>(Node-24-ready pins across all 4 workflows)"]
        M27["M27: Guard uv build in run_e2e.sh When INSTALL_SOURCE=pypi<br/>(Skip wheel build in PyPI mode, purge stale wheels)"]
        M28["M28: Fix Retired verity-core Name in AGENTS.md<br/>(Update AGENTS.md &amp; extend doc parity guard)"]
        M29["M29: Exact GitHub Project #5 Item Links Across TASK_BOARD.md<br/>(Backfill M1-M11 PVTI_... IDs &amp; parity guard)"]
    end

    subgraph Phase6["Phase 6: Portal, Realism, Distribution &amp; Unified CLI (v0.2.1–v0.2.2 Done)"]
        M38["M38: MkDocs Documentation Portal &amp; Task-to-Docs Pipeline<br/>(10 pages, build_docs_portal.py, GitHub Pages)"]
        M39_45["M39–M45: Feature Realism &amp; Product Alignment<br/>(AST rules, SARIF Pro gate, DB guard gate, Tier 1/2 parity)"]
        M30["M30: uvx Single-Token &amp; Homebrew Tap<br/>(verity-redteam-core, -V, JMartynov/tap/verity)"]
        M31["M31: CI Gates &amp; Brownfield Baseline Engine<br/>(verity.baseline, .verityignore, verity.toml, --fail-on-severity)"]
        M46["M46: Unified verity scan CLI, SBOM &amp; Drift<br/>(17 clients, BK-Tree typosquat, CycloneDX/SPDX, OWASP)"]
    end

    subgraph Phase7["Phase 7: Queued Adoption &amp; Next-Gen Roadmap (Active Backlog)"]
        Q1["M32–M37: Wave 1 Adoption &amp; SAST<br/>(GitHub Action, TS SAST, Skills, Auth Probe, ANSI, Guidance)"]
        Q2["M47–M53: Next-Gen UX &amp; Supply Chain<br/>(verity view, init/fix, --llm-assist, hooks, Sigstore, Reputation)"]
    end

    M1 --> M2
    M1 --> M3
    M2 --> M4
    M3 --> M4
    M4 --> M5
    M5 --> M6
    M6 --> M7
    M7 --> M8
    M8 --> M9
    M8 --> M10
    M9 --> M10
    M10 --> M11
    M11 --> M29
    M29 --> M38
    M38 --> M39_45
    M39_45 --> M30
    M30 --> M31
    M31 --> M46
    M46 --> Q1
    Q1 --> Q2
```

---

## Executive Priority & Decision Grouping Dashboard

- **Completion Snapshot (`78 / 78` `Done`, `0` Partially Done, `0` Todo, `0` In Progress)**: `M1`–`M78` (`Done`).

### Shipped Releases Summary (`v0.3.0`–`v0.8.4`)

- **`v0.3.0` (`859b7f4`)**: Opt-in FSM workflow gatekeeper (`TASK-43`) + README parity check update.
- **`v0.4.0` (`f660e8d`)**: `EPIC-2` continuous workstation config drift & secret daemon (`verity drift snapshot|check|watch`).
- **`v0.4.1` (`01f2aae`)**: `M74` sync PR `startup_failure` fix (`check-cross-refs.yml`, `upstream-sync.yml`) + `M77` `SqlSecurityGuard` `ORDER BY` subquery/conditional/sleep AST guard.
- **`v0.4.2` (`f78c191`) & `v0.4.3` (`1cad2e0`)**: `M48` (`TASK-84-FREE`) onboarding/config-fix implementation, docs, follow-ups (`d810aaa`..`3ee0b85`), and `uv.lock` bump.
- **`v0.4.4` (`e1343f3`)**: Opt-in `--explain` triage CLI & AI Triage rendering (`task89_free_impl`, `d595187`..`e1343f3`), CI hygiene & Node-24 Actions updates.
- **`v0.4.5` (`c979f1b`)**: `SemanticAssistClient` `org_memory` hook (`task98-free-impl`, `2a6b342`..`c979f1b`).
- **`v0.4.6` (`5c5891d`)**: `verity_remediate_apply` and `verity fix --code` Pro hooks (`TASK-124-PRO`, `498f11f`..`b1025e3`).
- **`v0.5.0` (`20499ab`)**: Standalone `verity-mcp` launcher & PyApp binary release workflow (`src/verity/entrypoint.py`, `.github/workflows/release.yml`), Docker image release pipeline (`.github/workflows/docker-release.yml`, `docker/`), pure-stdlib telemetry module (`src/verity/telemetry/`), client onboarding patchers (`src/verity/onboarding/{claude_desktop,vscode_copilot}.py`).
- **`v0.5.1` (`fe8f39f`, `20499ab..fe8f39f`)**:
  - `9459dbb`: `.github/workflows/release.yml` artifact download `pattern: verity-mcp-*`.
  - `a00920e`: `.github/workflows/release.yml` `PYAPP_SKIP_INSTALL: "false"`.
  - `05a5e92`: `src/verity/entrypoint.py` `-V`/`--version` support + `src/verity/mcp_server/server.py` dynamic `__version__`.
  - `1f7cb67`: `src/verity/mcp_server/server.py` replace hardcoded `"1.0.0"` in `health_check` with `__version__`.
- **`explain` Action Wiring (shipped in `v0.5.1`)**: Wired `explain` input / `--explain` flag into `action.yml` and `docs/ci/github-actions.md`.
- **`v0.5.2`**: Added `SCAN_RC` capture and missing `verity-results.json` fail-fast guard in `action.yml` for `--explain` (exits `2` with `::error::` citing `verity-pro` instead of raising `FileNotFoundError`), bash-level regression tests in `tests/unit/test_workflow_hygiene.py`, and updated `docs/ci/github-actions.md`.

- **`v0.6.0`**: `M57` (`TASK-114-FREE`) default ANSI/Unicode sanitization & nonce-framed untrusted evidence (`699d799`, `db3952b`).
- **`v0.7.0`**: `M58` (`TASK-115-FREE`) LLM-safe JSON envelope, `ERR_*` codes & compliance control matrix (`75b9ba7`).
- **`v0.8.0`**: `M56`, `M59`–`M66`, `M71`–`M72`, `M75` complete (merged at `691cf89`; 1,542 passed, 0 failed, 1 skipped; `ruff` clean; `--demo` 4/4).
- **`v0.8.1`** (`b830c13`, tag `14ffdc9`, `2026-12-27`): Linux CI stdio `bwrap` `/tmp` mount (`src/verity/discovery/transports/stdio.py`), SARIF action test (`.github/workflows/test_action.yml`), and e2e collapsed surface (`tests/e2e_containers/verify_all_scenarios.sh`) (`7689d40`).
- **`v0.8.2`** (`e34117f`, tag `7f30670`, `2026-12-27`): Review hardening batches B1–B3 (`9143405`, `d7be2d7`/`e53f750`, `8dd66f0`, `4dd0622`), PyApp `Swatinem/rust-cache@v2` and `timeout-minutes: 30` in `.github/workflows/release.yml` (`9143405`), e2e M57 sanitized `SEC-STATIC-UNPINNED-PACKAGE` message (`a7cf9a4`), and `tests/unit/test_review_fixes_b1.py`.
- **`v0.8.3`** (`5daf9a5`, tag `9921bae`, `2026-12-27`): Shell denylist expansion (`src/verity/discovery/transports/stdio.py`), CA fallback warning (`src/verity/scanner/semantic_assist.py`), and e2e Scenario 9 update for M56 free SARIF v2.1.0 (`10f5de7`). Tagged and published on PyPI.
- **`v0.8.4`** (`Shipped (2026-12-27)`, `cd39b1a`, tag `v0.8.4`): `M78` — `github/codeql-action/upload-sarif@v4` (`action.yml:425`), full SARIF doc/action parity sweep, plus `903544e` (`fix(review): selector-bounded stdio reader, grounding dedup, embargo trigger`) and `0b1a2ac` (`test(e2e): pass --global / --config-file for M61 project-scoped scan default`). Live on PyPI (`verity-redteam-core==0.8.4`, run `52145659424`), GitHub Release `v0.8.4` (8 assets incl. wheel, sdist, `SHA256SUMS*`, 4 PyApp binaries), Docker (`52144695139`), e2e-containers (`52144695122`), Pages (`52144690801`/`52144748786`), CI (`52145656700`), `Test Verity Action` (`52145656625`), Homebrew Tap (`52148378009`, PR #23 merged), and `verity-scan-action` `v1.0.37` (run `52144739105`, 7/7 E2E green, floating `v1` at `56f107ea`, `rev: v0.8.4`).

### High Priority (`P0`) Focus Queue (All `Done`)

- `M56` (`Done` — Free OASIS SARIF v2.1.0 export in `verity-redteam-core`, `v0.8.0`)
- `M57` (`Done` — Default ANSI/Unicode sanitization & nonce-framed untrusted evidence, `v0.6.0`)
- `M58` (`Done` — LLM-safe JSON envelope, `ERR_*` codes & compliance control matrix, commit `75b9ba7`)
- `M59` (`Done` — Collapse default `verity serve` surface to 3 core tools & omit unlicensed Pro actions, `v0.8.0`)
- `M60` (`Done` — JSONC-safe `verity mcp install`, `AtomicBackupManager` & durable command resolution, `v0.8.0`)
- `M61` (`Done` — Zero-init `verity scan .` project scope & dev loopback noise tuning, `v0.8.0`)

### Medium Priority (`P1`) Focus Queue (All `Done`)

- `M62` (`Done` — Injection-safe `SKILL.md` & non-TTY safe `verity init`, `v0.8.0`)
- `M63` (`Done` — `verity doctor [--format json] [--smoke]` health & spawnability diagnostics, `v0.8.0`)
- `M64` (`Done` — Hardened `--live` MCP sandboxing & `.verity/mcp-lock.json` supply-chain pinning, `v0.8.0`)
- `M65` (`Done` — Production `httpx` client & multi-span grounding for `verity scan --llm-assist`, `v0.8.0`)
- `M71` (`Done` — Targeted Upstream Disclosure & Embargo Guard, `v0.8.0`)
- `M72` (`Done` — Dedicated Mention Linter, Comment Scanning & Maintainer Bypass, `v0.8.0`)
- `M74` (`Done` — Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs)
- `M75` (`Done` — OSV.dev & Downstream Consumer Verification, `v0.8.0`)

### Low Priority (`P2`) Queue

- `M66` (`Done` — Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP, `v0.8.0`)
- `M73` (`Done` — verified `2026-12-29`; GHSA pivot & manual Glama/`mcpservers.org` steps documented) — External Curated List & OSV.dev Feed Submissions

### Grouped by Decisions / Target Files / Purposes

1. *Group A — Zero-Friction Distribution & CI/CD Adoption* (`M30` [Done], `M31` [Done], `M32` [Done], `M48` [Done], `M76` [Done], `M74` [Done], `M60` [Done], `M61` [Done], `M62` [Done], `M63` [Done])
2. *Group B — Multi-Language & Multi-Framework SAST Expansion* (`M33` [Done], `M34` [Done], `M52` [Done], `M39` [Done])
3. *Group C — Transport, Deception & Supply-Chain Hardening* (`M35` [Done], `M36` [Done], `M46` [Done], `M51` [Done], `M53` [Done], `M44` [Done], `M67` [Done], `M68` [Done], `M69` [Done], `M70` [Done], `M57` [Done], `M64` [Done], `M71` [Done], `M72` [Done], `M73` [Done], `M75` [Done])
4. *Group D — Agent Guidance, Local Viewer & Opt-In Advisory Hooks* (`M37` [Done], `M47` [Done], `M49` [Done], `M50` [Done], `M40` [Done], `M43` [Done], `M56` [Done], `M58` [Done], `M59` [Done], `M65` [Done], `M66` [Done])
5. *Group E — Product Documentation & Open-Core Foundation* (`M1`–`M29` [Done], `M38` [Done], `M41`–`M42` [Done], `M45` [Done])

## 📋 Task Matrix & Status Overview

| Task Key | Task Title | Architectural Scope | Task Spec | Status | GitHub Project #5 Item |
| :---: | :--- | :--- | :--- | :---: | :---: |
| **M1** | **Plugin Foundation & Core MCP Server** | Plugin protocols, entry points, stdlib JSON-RPC MCP server | Inline below | `Done` | [View Item #M1](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ99Q`) |
| **M2** | **Workstation Discovery & Static Screening** | 9-client scanner, 13-rule StaticRuleEvaluator, fingerprinting, OSV cache | Inline below | `Done` | [View Item #M2](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ-AE`) |
| **M3** | **Deterministic SQL AST Guard** | Cohesive 245-line `SqlSecurityGuard` (`sqlglot`), Pro Snowflake guard | Inline below | `Done` | [View Item #M3](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ-DA`) |
| **M4** | **Link `verity-pro` to `verity-core` via `uv` Workspace** | `[tool.uv.sources]`, `src/verity_pro/` packaging, remove duplicated core | Inline below | `Done` | [View Item #M4](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ-Gg`) |
| **M5** | **Net-New Free CLI & 4 In-Memory Synthetic Targets** | `verity scan`, `test --demo`, `serve`, Rich tables, 4 zero-Docker targets | Inline below | `Done` | [View Item #M5](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ-I8`) |
| **M6** | **CI/CD & Launch Readiness** | Multi-platform GitHub Actions matrix, `uv build` wheel, Pro regression | Inline below | `Done` | [View Item #M6](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhJQ-Mo`) |
| **M7** | **CLI Parity, `ConsolidatedSecurityAuditor` Wiring & YAML Config Support** | Wire secret scrubbing, shell wrappers, OSV CVEs & YAML parsing into `verity scan` | [M7_cli_parity_and_auditor_wiring.md](docs/tasks/M7_cli_parity_and_auditor_wiring.md) | `Done` | [View Item #M7](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKMCKw`) |
| **M8** | **Ground-Zero Empty-Container E2E Customer Verification Suite** | Clean-room Docker matrix (`wheel`/`pypi`), real + fixture MCP targets, 6 scenarios | [M8_empty_container_e2e_verification.md](docs/tasks/M8_empty_container_e2e_verification.md) | `Done` | [View Item #M8](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKMCQA`) |
| **M9** | **Dynamic, Narrow Terminal Screencast GIF (Charmbracelet VHS in Docker)** | Reproducible VHS `.tape` (`~860x440`), 4 live scenes, `gifsicle`-optimized `demo.gif` | [M9_dynamic_narrow_demo_gif.md](docs/tasks/M9_dynamic_narrow_demo_gif.md) | `Done` | [View Item #M9](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKMCU4`) |
| **M10** | **Customer-Focused `README.md` Restructure & CLI Documentation Parity Test** | Pain-point-first README with container-verified outputs, `demo.gif`, CI parity test | [M10_customer_readme_restructure_and_parity.md](docs/tasks/M10_customer_readme_restructure_and_parity.md) | `Done` | [View Item #M10](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKMCYw`) |
| **M11** | **Credential Detection Hardening, Packaging/Display Polish & `v0.2.0` PyPI Release** | DSN & value-pattern secret checks, SPDX license, `Rule` `no_wrap=True`, `v0.2.0` publish + live PyPI E2E | [M11_credential_hardening_polish_and_v020_release.md](docs/tasks/M11_credential_hardening_polish_and_v020_release.md) | `Done` | [View Item #M11](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKNnNg`) |
| **M12** | **Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support** | Incremental SSE frame parser, Streamable HTTP `mcp-session-id`, legacy SSE endpoint, unit tests & real `FastMCP` E2E | [M12_streaming_sse_streamable_http_transport.md](docs/tasks/M12_streaming_sse_streamable_http_transport.md) | `Done` | [View Item #M12](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKPNQ0`) |
| **M13** | **Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI** | `detect_rug_pull` MCP action, `verity test --save-baseline`/`--baseline`, unit tests & mutable server E2E | [M13_expose_ucp_rug_pull_detection.md](docs/tasks/M13_expose_ucp_rug_pull_detection.md) | `Done` | [View Item #M13](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKPQE0`) |
| **M14** | **True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support** | Zero-socket `VERITY_OFFLINE` across `data_fetcher`/matchers, expired-cache/baseline, unit tests & `--network none` E2E | [M14_true_offline_airgapped_mode.md](docs/tasks/M14_true_offline_airgapped_mode.md) | `Done` | [View Item #M14](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKPSWU`) |
| **M15** | **Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version** | Return `None` for unpinned version, emit `SEC-STATIC-UNPINNED-PACKAGE`, unit tests & real `mcp-remote` E2E | [M15_unpinned_mcp_package_detection.md](docs/tasks/M15_unpinned_mcp_package_detection.md) | `Done` | [View Item #M15](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKPUAU`) |
| **M16** | **Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values** | Shared credential pattern registry, extended key names, full scrubbing, unit tests & container E2E | [M16_cloud_credential_pattern_detection.md](docs/tasks/M16_cloud_credential_pattern_detection.md) | `Done` | [View Item #M16](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKPito`) |
| **M17** | **Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support)** | Pass `read=dialect` (default `postgres`), expose `--dialect` on `verity test --sql` & `verity_database_guard`, unit tests & SQLite/MySQL E2E | [M17_dialect_aware_sql_security_guard.md](docs/tasks/M17_dialect_aware_sql_security_guard.md) | `Done` | [View Item #M17](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQV5Y`) |
| **M18** | **Sync SARIF Exporter Driver Version with `verity.__version__`** | Replace hardcoded `"0.1.0"` in `_stdlib_sarif_exporter` with `verity.__version__`, unit tests & container SARIF E2E | [M18_sarif_driver_version_sync.md](docs/tasks/M18_sarif_driver_version_sync.md) | `Done` | [View Item #M18](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWdQ`) |
| **M19** | **Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing** | Expose `--live-probe` on `verity scan`, thread into `auditor.audit_server()`, isolate dead servers, unit tests & container E2E | [M19_scan_live_probe_flag.md](docs/tasks/M19_scan_live_probe_flag.md) | `Done` | [View Item #M19](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWho`) |
| **M20** | **Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard** | Add 4-badge Hero row above tagline in `README.md`, doc parity guard & wheel metadata container check | [M20_readme_hero_badges.md](docs/tasks/M20_readme_hero_badges.md) | `Done` | [View Item #M20](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWlY`) |
| **M21** | **Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output** | Sync two ellipsized README tables to snapshots `01`/`02`, run full `verity test --demo` in Scene 4, re-record `demo.gif` & parity tests | [M21_sync_demo_gif_and_readme_tables.md](docs/tasks/M21_sync_demo_gif_and_readme_tables.md) | `Done` | [View Item #M21](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWqY`) |
| **M22** | **Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger** | Guard `.github/workflows/workflow.yaml` duplicate PyPI upload, publish `v0.2.0` GitHub Release notes, workflow unit test & PyPI E2E | [M22_github_release_v020_and_workflow_guard.md](docs/tasks/M22_github_release_v020_and_workflow_guard.md) | `Done` | [View Item #M22](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWuQ`) |
| **M23** | **Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md`** | Make PyPI primary install path, move source build into `<details>`, add parity test & cold PyPI container check | [M23_remove_stale_pypi_caveat.md](docs/tasks/M23_remove_stale_pypi_caveat.md) | `Done` | [View Item #M23](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQWx4`) |
| **M24** | **Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing** | Add `DATABASE_URL` DSN + safe twin, `CUSTOM_FIELD=sk-…` leak assertions, and live DVMCP `verity test --command` probing | [M24_container_e2e_dsn_and_live_dvmcp.md](docs/tasks/M24_container_e2e_dsn_and_live_dvmcp.md) | `Done` | [View Item #M24](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQW1E`) |
| **M25** | **Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml`** | Add nightly `0 4 * * *` cron trigger to `e2e-containers.yml` and workflow hygiene unit test | [M25_nightly_e2e_containers_cron.md](docs/tasks/M25_nightly_e2e_containers_cron.md) | `Done` | [View Item #M25](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQW4w`) |
| **M26** | **Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows** | Upgrade `actions/checkout` and `astral-sh/setup-uv` to Node-24-ready versions across all 4 workflows + unit test | [M26_upgrade_github_actions_pins.md](docs/tasks/M26_upgrade_github_actions_pins.md) | `Done` | [View Item #M26](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQW9A`) |
| **M27** | **Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi`** | Guard `uv build` behind `INSTALL_SOURCE=wheel`, clean stale wheels, unit test & dual-mode container E2E | [M27_guard_uv_build_in_run_e2e.md](docs/tasks/M27_guard_uv_build_in_run_e2e.md) | `Done` | [View Item #M27](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQXBQ`) |
| **M28** | **Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard** | Replace `verity-core` with `verity-redteam-core` in `AGENTS.md` and extend `test_no_stale_package_references` | [M28_fix_agents_md_retired_package_name.md](docs/tasks/M28_fix_agents_md_retired_package_name.md) | `Done` | [View Item #M28](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQXFA`) |
| **M29** | **Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`)** | Harvest `PVTI_…` item IDs via `gh project item-list 5`, backfill `M1`–`M11` rows/sections, add dynamic parity guard | [M29_exact_task_board_project_links.md](docs/tasks/M29_exact_task_board_project_links.md) | `Done` | [View Item #M29](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhKQXJA`) |

### 📦 Wave 1 Adoption, Docs Portal, Feature Realism & Next-Gen Roadmap (`M30`–`M78`)

> Canonical technical specs and ATDD matrices live in [`docs/tasks/`](docs/tasks). Each row below tracks the `verityredteam-free` deliverable on [Project #5](https://github.com/users/JMartynov/projects/5).

| Task Key | Task Title | Architectural Scope | Task Spec | Status | GitHub Project #5 Item |
| :---: | :--- | :--- | :--- | :---: | :---: |
| **M30** | **`uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`)** | Dual `verity`/`verity-redteam-core` entrypoints, `-V`/`--version`, `[project.urls]`, `generate_homebrew_formula.py`, live `JMartynov/homebrew-tap` (`v0.2.2`) | [M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md](docs/tasks/M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md) | `Done` | [View Item #M30](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPUU`) |
| **M31** | **CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`)** | Stdlib `verity.baseline` (`paths`, `fingerprint`, `ignore`, `inline`, `store`), `--fail-on-severity`, multi-file `--path`, MCP parity (`--format sarif` Pro-gated per `M40`) | [M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md](docs/tasks/M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md) | `Done` | [View Item #M31](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPYA`) |
| **M32** | **Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`)** | `.pre-commit-hooks.yaml` (`verity-scan`, `verity-scan-configs`, `verity-scan-uvx`), `action.yml`, `.github/workflows/test_action.yml`, README/portal docs, live `JMartynov/verity-scan-action@v1` (`v0.2.3`) | [M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md](docs/tasks/M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md) | `Done` | [View Item #M32](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPcI`) |
| **M33** | **TypeScript / JavaScript MCP SAST Scanner (`TASK-90`)** | Polyglot `.ts`/`.tsx`/`.js`/`.mjs` discovery in `McpAstScannerEngine`, `typescript_ast.py`, 5 `VERITY-AST-TS-*` sink rules, UCP/StaticRule wiring (`v0.2.5`) | [M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md](docs/tasks/M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md) | `Done` | [View Item #M33](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPfA`) |
| **M34** | **Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`)** | `InstructionFileScanner` (6 formats), `ToxicFlowAnalyzer` lethal-trifecta correlation (`VERITY-TOXIC-FLOW-*`), `--skills` / `--toxic-flows` (`v0.2.6`) | [M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md](docs/tasks/M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md) | `Done` | [View Item #M34](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPjE`) |
| **M35** | **Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`)** | `DiscoveredServerConfig.headers` (redacted `header_keys`), `--header`/`--bearer-token`, `--identify-as`, differential `--detect-bait-and-switch` (`v0.2.7`) | [M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md](docs/tasks/M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md) | `Done` | [View Item #M35](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPm8`) |
| **M36** | **ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`)** | Explicit ANSI/BiDi/Tag/zero-width `StaticRuleEvaluator` rules, `VERITY-UCP-UNICODE-ANOMALY` wiring, `--visualize-ansi-codes` (`v0.2.8`) | [M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md](docs/tasks/M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md) | `Done` | [View Item #M36](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPrY`) |
| **M37** | **MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`)** | Expose `verify_physical_database` / `generate_safe_parameterized_query` in `schemas.py`, `DualPathRouter` + `next_recommended_actions`, `--unified-only` (`v0.2.9`) | [M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md](docs/tasks/M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md) | `Done` | [View Item #M37](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLJPuo`) |
| **M38** | **Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`)** | MkDocs Material portal (`mkdocs.yml`), 10 deep guides/catalogs, `scripts/build_docs_portal.py`, GitHub Pages workflow | [M38_web_documentation_portal_and_task_publisher.md](docs/tasks/M38_web_documentation_portal_and_task_publisher.md) | `Done` | [View Item #M38](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLOM2U`) |
| **M39** | **Python AST Real-World Rules & Import Aliases (`TASK-102`)** | Alias resolution in `visit_Call` plus real def-use CWE-22 / CWE-89 / CWE-862 rules in `src/verity/scanner/python_ast.py` | [M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md](docs/tasks/M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md) | `Done` | [View Item #M39](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvl0M`) |
| **M40** | **Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`)** | `_pro_plugin_available()` SARIF gate (`PRO_FEATURE_REQUIRED`, exit code `2`) and real `line_number` / `uri` in `src/verity/cli.py` | [M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md](docs/tasks/M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md) | `Done` | [View Item #M40](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvmAQ`) |
| **M41** | **Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`)** | Tier 1 / Tier 2 homepage, single auxiliary appendix, and runtime-registry parity (`STATIC_RULE_IDS`, `AST_RULE_IDS`, `TARGET_SLUGS`, `MCP_TOOL_NAMES`) | [M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md](docs/tasks/M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md) | `Done` | [View Item #M41](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvmDo`) |
| **M42** | **Pro Features Showcase & Comparison Docs in Free (`TASK-107`)** | `docs/pro/enterprise_features.md`, Free vs Pro matrix, `PRO_FEATURE_REQUIRED` contract | [M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md](docs/tasks/M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md) | `Done` | [View Item #M42](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvmsE`) |
| **M43** | **Free MCP Database Guard Pro Gating (`TASK-109-FREE`)** | `PRO_FEATURE_REQUIRED` gate for `validate_nosql_filter` and `enforce_volume_policy` in `src/verity/mcp_server/handlers/database_guard.py` | [M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md](docs/tasks/M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md) | `Done` | [View Item #M43](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvm_M`) |
| **M44** | **Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`)** | Destructive-verb blocking in `readonly_guard.py` and formula de-hardcoding in `dual_path_router.py` | [M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md](docs/tasks/M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md) | `Done` | [View Item #M44](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvmgk`) |
| **M45** | **Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`)** | `README.md` Tier 1 / Tier 2 focus, Pro showcase, and registry / badge parity | [M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md](docs/tasks/M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md) | `Done` | [View Item #M45](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhLvnMQ`) |
| **M46** | **Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`)** | 17-client discovery with JSONC, composable `--scanners`, offline BK-Tree typosquat, conflicts, reachability, OWASP scorecards, CycloneDX/SPDX SBOM, inventory drift, MCP parity (`v0.2.2`) | [M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md](docs/tasks/M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md) | `Done` | [View Item #M46](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjAI`) |
| **M47** | **Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`)** | Interactive loopback HTTP+SSE control center, Hero Quick-Launch & 6 full-feature views, 4-layer DNS-rebinding/CSP/token security, `activity.py` 1-line logger, secret-scrubbed indexer, `ViewerRegistry` | [M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md](docs/tasks/M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md) | `Done` | [View Item #M47](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjFQ`) |
| **M48** | **Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`)** | Lossless `JsoncPatcher`, `AtomicBackupManager` rollback, `verity init` wizard & `verity fix` dry-run/write config remediation (`v0.2.10`) | [M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md](docs/tasks/M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md) | `Done` | [View Item #M48](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjKw`) |
| **M49** | **Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`)** | Wire `DualPathRouter` in `auditor.py`, fix `TEMPLATE_INDICATORS`, pure-stdlib `semantic_assist.py` with exact `evidence_span` guard, `--llm-assist` (`v0.2.11`) | [M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md](docs/tasks/M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md) | `Done` | [View Item #M49](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjOY`) |
| **M50** | **Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`)** | `set_autofix_provider`/`set_explain_provider`, `synthesize_verified_patch`/`explain_finding_context` schemas, `PRO_FEATURE_REQUIRED` gates (`v0.2.12`) | [M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md](docs/tasks/M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md) | `Done` | [View Item #M50](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjTI`) |
| **M51** | **Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`)** | 6,643 passports + 934 OSV vulns bundled sync, Sigstore/manifest verification in `data_fetcher.py`, dedup `StaticConfigScanner` (`v0.2.13`) | [M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md](docs/tasks/M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md) | `Done` | [View Item #M51](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjXY`) |
| **M52** | **Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`)** | `agent_common.py`, `langchain_ast.py`, `crewai_ast.py`, `autogen_ast.py` visitors + optional `yara_engine.py` graceful fallback (`v0.2.14`) | [M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md](docs/tasks/M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md) | `Done` | [View Item #M52](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjcE`) |
| **M53** | **Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`)** | Opt-in `ReputationScorer` (0-100) on `DualPathRouter` Path B, `--min-reputation-score` CLI flag, `VERITY_OFFLINE=1` neutral fallback (`v0.2.15`) | [M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md](docs/tasks/M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md) | `Done` | [View Item #M53](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMEjic`) |
| **M54** | **GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`)** | Fix `homebrew-tap.yml` fallback/`--from-lock`/`ruby -c`/`HOMEBREW_TAP_TOKEN` preflight, GitHub Release assets + post-publish PyPI E2E in `workflow.yaml`, add `upstream-sync.yml` | [M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md](docs/tasks/M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md) | `Done` | [View Item #M54](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMX-Sc`) |
| **M55** | **CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`)** | Dynamic workflow discovery in `test_workflow_hygiene.py`, dynamic `VERITY_VERSION` across E2E Dockerfiles & parity tests, `scripts` ruff + portal PR check | [M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md](docs/tasks/M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md) | `Done` | [View Item #M55](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhMX-Wo`) |
| **M56** | **Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`)** | Remove SARIF Pro gate in `cli.py`, `viewer/actions.py`, `findings.js`, `action.yml`; preserve `artifactLocation.uri`, `region.startLine`, `verity.__version__` | [M56_TASK_113_FREE_SARIF_V210_CORE.md](docs/tasks/M56_TASK_113_FREE_SARIF_V210_CORE.md) | `Done` | [View Item #M56](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMCxo`) |
| **M57** | **Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`)** | Always-on 4-layer ANSI/BiDi/tag/zero-width escaping (`<=240` chars), `evidence.escaped_snippet`, `<untrusted_evidence nonce="...">`, TTY-only `--visualize-ansi-codes`, pure JSON/SARIF `stdout` (`v0.6.0`, commits `699d799`, `db3952b`) | [M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md](docs/tasks/M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md) | `Done` | [View Item #M57](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMC6k`) |
| **M58** | **LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`)** | Top-level `schema_version: "1.0"`, `status`, `exit_code`, `command_succeeded: true` on exit 0/1, 6 `ERR_*` codes + `next_action`, `--compliance` `control_matrix` in `sbom.py` & Markdown (commit `75b9ba7`) | [M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md](docs/tasks/M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md) | `Done` | [View Item #M58](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDCM`) |
| **M59** | **Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`)** | Default 3 read-only tools (`verity_scan`, `verity_policy_check`, `verity_remediate_preview`) + 2 prompts, `--legacy-tools`/`--profile db`, omit unlicensed Pro tools (`retryable: false`), `stdio` default | [M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md](docs/tasks/M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md) | `Done` | [View Item #M59](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDLg`) |
| **M60** | **JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`)** | `verity mcp install`/`rollback`, `--scope project`/`user`, `tokenize_jsonc` + `AtomicBackupManager`, `resolve_durable_mcp_command`, client-aware `--dry-run`-default `verity fix` | [M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md](docs/tasks/M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md) | `Done` | [View Item #M60](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDUc`) |
| **M61** | **Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`)** | Zero-init defaults + `.verity/` `.gitignore` hint, project-scoped `MultiClientConfigScanner` (`--global` opt-in, `stale_config`), loopback `info`/`low` tuning | [M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md](docs/tasks/M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md) | `Done` | [View Item #M61](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDbs`) |
| **M62** | **Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`)** | `!sys.stdin.isatty()` / `--yes` non-blocking init, injection-safe `.agents/skills/verity-security/SKILL.md` (`--no-skill`), `--update-agents-md` opt-in | [M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md](docs/tasks/M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md) | `Done` | [View Item #M62](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDk4`) |
| **M63** | **`verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`)** | Validate configs, `SKILL.md`, durable MCP GUI spawnability, Ollama `/api/tags` (`250 ms`), non-secret auth refs, cached probes (`<300 ms`), `--check-keychain`, `--smoke` | [M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md](docs/tasks/M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md) | `Done` | [View Item #M63](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMDt4`) |
| **M64** | **Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`)** | `StdioDiscoveryTransport` shell denylist, stripped env + isolated `TMPDIR`/`HOME`, `1 MiB`/`10s`/`os.killpg`, `sandbox-exec`/`bwrap`, `verity lock` + canonical `tool_sha256` drift | [M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md](docs/tasks/M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md) | `Done` | [View Item #M64](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMD30`) |
| **M65** | **Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`)** | `httpx` (`trust_env=True`, base URLs, `SSL_CERT_FILE`, `Retry-After`, provider SSE) + `GroundedFinding` (`CodeSpan`) `verify_multi_span_grounding` | [M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md](docs/tasks/M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md) | `Done` | [View Item #M65](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMEAw`) |
| **M66** | **Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`)** | `verity discover` (`TargetStatus` state machine), `ExecutionBackend` protocol, `AcpExecutionBackend` (`agent-client-protocol`), `HeadlessCliBackend` (`pty` fallback + two-tier watchdog) | [M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md](docs/tasks/M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md) | `Done` | [View Item #M66](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOMELc`) |
| **M67** | **Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`)** | `MCPFingerprintRecord` Draft 2020-12 schema, normalized `PURL`/`repo_url`/`commit_sha`, OSV `aliases`/`related` hygiene, Sigstore Rekor coordinates, Git trailers & `validate-provenance.yml` (`v0.2.16`) | [M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md](docs/tasks/M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md) | `Done` | [View Item #M67](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOlHDs`) |
| **M68** | **Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`)** | Per-record `MCPVULN-YYYY-NNNN.json` OSV v1.6.0 feed, deterministic `osv-records.zip` + `SHA256SUMS` release packaging, checksum-verified offline load & curated-list onboarding (`v0.2.16`) | [M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md](docs/tasks/M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md) | `Done` | [View Item #M68](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOlHFU`) |
| **M69** | **Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`)** | `.github/PULL_REQUEST_TEMPLATE.md` neutral `owner/repo#123` guidance, closing-keyword ban, max link cap & `scripts/check_cross_refs.py` API guardrail in `.github/workflows/check-cross-refs.yml` (`v0.2.16`) | [M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md](docs/tasks/M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md) | `Done` | [View Item #M69](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhOlHGo`) |
| **M70** | **Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`)** | Verified `SHA256SUMS.txt` snapshot downloads & verbatim `RELEASE_DELTA.md` chaining (`scripts/format_upstream_delta.py`), `mcp-vulnerabilities` (`5b52b87`) & `mcp-fingerprints` sync concurrency/self-trigger isolation (`v0.2.18`) | [M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md](docs/tasks/M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md) | `Done` | [View Item #M70](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPOKnY`) |
| **M71** | **Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`)** | `SECURITY.md`, `scripts/check_embargo.py` disclosure state machine (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`, `human_reviewed_by` & PVR preflight), `.github/workflows/embargo-guard.yml`, `docs/ecosystem/disclosure_templates.md`, `.github/ISSUE_TEMPLATE/`, `tests/unit/test_embargo_guard.py` | [M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md](docs/tasks/M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md) | `Done` | [View Item #M71](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPiHls`) |
| **M72** | **Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`)** | `.github/workflows/lint-mentions.yml` (`issue_comment`, `pull_request_review_comment`, `pull_request`, `approved-upstream-ping` bypass, `fingerprints/**/*.json` & `vulnerabilities/**/*.json` coverage), `scripts/lint_mentions.py`, `tests/unit/test_mention_linter.py` | [M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md](docs/tasks/M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md) | `Done` | [View Item #M72](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPiHqs`) |
| **M73** | **External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`)** | Verified `2026-12-29`: `mcp-vulnerabilities` `v1.8.40` feed assets, `google/osv.dev` `#6111`/`#6213`/`#6269` → `GHSA` + `ossf/osv-schema#568` pivot, and `punkpeye` Glama / `wong2` `mcpservers.org/submit` manual owner steps in `docs/ecosystem/curated_lists.md` | [M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md](docs/tasks/M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md) | `Done` | [View Item #M73](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPiHwM`) |
| **M74** | **Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`)** | Fix `.github/workflows/check-cross-refs.yml` (`pull_request_target` -> `pull_request` + `concurrency:`) and `.github/workflows/upstream-sync.yml` (4s merge-before-check-starts race), update `tests/unit/test_cross_repo_thread_linking.py` (cross-ref `verityredteam` `TASK-125-PRO`) | [M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md](docs/tasks/M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md) | `Done` | [View Item #M74](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPiH1s`) |
| **M75** | **OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`)** | End-to-end ingestion check of `mcp-vulnerabilities-osv.zip` / `osv-records.zip` via `osv-scanner` offline/feed mode in CI / `.github/workflows/e2e-containers.yml` + `tests/unit/test_osv_consumer_parity.py` | [M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md](docs/tasks/M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md) | `Done` | [View Item #M75](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhPiH6U`) |
| **M76** | **15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`)** | Unwrap nested `command` dicts for Zed (`path`/`args`/`env`) & VS Code/Copilot (`command`/`args`/`env`), add Linux Claude Desktop + Windows Zed/Goose paths, include `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR`, add `tests/unit/test_config_scanner_parity.py` | [M76_15_client_mcp_config_parity.md](docs/tasks/M76_15_client_mcp_config_parity.md) | `Done` | [View Item #M76](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhQpz-s`) |
| **M77** | **SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`)** | Block `exp.Subquery`, `exp.Select`, `exp.Case`, `exp.If`, and `SLEEP`/`PG_SLEEP`/`BENCHMARK` inside `exp.Order` clauses across all 7 SQL dialects (`rule_id=DISALLOW_ORDER_BY_SUBQUERY`), merged at `99ae9b6`, add `tests/unit/test_sql_guard_order_by.py` | [M77_sql_guard_order_by_hardening.md](docs/tasks/M77_sql_guard_order_by_hardening.md) | `Done` | [View Item #M77](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhTclzc`) |
| **M78** | **Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`)** | `verityredteam-free` `v0.8.3` is already tagged & on PyPI; fix failing `verity-scan-action` run `52125895192` (`Check sarif output wiring` in `test_action.yml:120`), bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `action.yml:425`, run full parity sweep, and ship `v0.8.4` (incl. `903544e`, `0b1a2ac`) to unblock `verity-scan-action` sync release | [M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md](docs/tasks/M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md) | `Done` | [View Item #M78](https://github.com/users/JMartynov/projects/5) (`PVTI_lAHOD-xmQM4Br351zhVkt3Q`) |

---

## Cross-Repo Epics (GitHub Project #2)

### EPIC-2: Continuous Workstation Configuration Drift & Secret Daemon (`verityredteam#91`)

| Field | Value |
| --- | --- |
| **Issue** | `verityredteam#91` |
| **Project #2 Item** | [Project #2](https://github.com/users/JMartynov/projects/2) (`PVTI_lAHOD-xmQM4BfzE2zg7Yd4g`) |
| **Priority** | P1 |
| **Status** | **Done** |

**Deliverables**
- `src/verity/drift/` (`models.py`, `store.py`, `detector.py`, `watcher.py`): redacted baseline snapshots (`~/.verity/drift/baseline.json`, POSIX `0600`), structural/secret drift detection, and zero-dependency polling watcher.
- `verity drift snapshot`, `verity drift check` (`--audit`, `--format text|json|sarif` with Pro-gated SARIF), and `verity drift watch` (`--interval`, `--max-cycles`, `--format text|json|jsonl`), exit codes `0` (clean), `2` (drift), `1` (error).
- Documentation updated in `README.md`, `docs/cli/reference.md`, and `docs/index.md`.

---

## 🏗️ Detailed Migration Task Specifications

---

### M1: Plugin Foundation & Core MCP Server

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 1, Task PRO-1 & PRO-2; Phase 2, Task FREE-1 & FREE-5)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Gap #1: Zero-framework stdlib JSON-RPC 2.0; Gap #2: Decouple 5 hardcoded Pro imports)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ99Q`

#### Context
Decouple Pro internals behind Python `importlib.metadata.entry_points(group="verity.plugins")` and pure-stdlib JSON-RPC 2.0 MCP server (`server.py`, NO `FastMCP`/`click`/`pydantic` bloat). Establishes the foundational runtime abstraction barrier so that `verity-core` can run completely standalone without any proprietary or heavy external dependencies, while allowing `verity-pro` to dynamically register enterprise extensions when present.

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Scaffold `pyproject.toml` with:
  - `name = "verity-core"`
  - `requires-python = ">=3.12,<3.15"`
  - Minimal dependencies: `sqlglot>=25.0.0`, `packaging>=24.0`, `mcp-fingerprints>=1.3.6`, `mcp-vulnerabilities>=1.2.2`, `rich>=13.7.0`
- Create `README.md` and `LICENSE` (Apache-2.0).
- Migrate pure-stdlib `src/verity/mcp_server/`:
  - `server.py` (pure stdlib `json`, `http.server.ThreadingHTTPServer` JSON-RPC 2.0)
  - `schemas.py`, `protocols.py`, `plugin_loader.py`, `bootstrap.py`, `stream_logger.py`, `tools.py`, `handlers/`
- Add test suite `tests/unit/test_mcp_server_handshake.py`.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv sync
  uv run pytest tests/unit/test_mcp_server_handshake.py -q
  uv run python -m verity.mcp_server.server --help
  ```

#### Acceptance Criteria
- [x] `verity-redteam-core` MCP server initializes standalone with zero Pro imports and responds to stdio JSON-RPC handshake.
- [x] Plugin loader discovers plugins registered under entry-point group `"verity.plugins"`.
- [x] All missing Pro features return `PRO_FEATURE_REQUIRED` gracefully without `ImportError`.
- [x] `pytest tests/` and `ruff check src tests` pass cleanly in `verityredteam-free`.

---

### M2: Workstation Discovery & Static Screening

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 2, Task FREE-2 & FREE-3)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Gap #4: Cover all 13 exact `VERITY-STATIC-*` rules; Gap #2: Parameterize `active_bridge.py`)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ-AE`

#### Context
Deliver the 5-second single-player audit: 9-client workstation secret scanning, 13-rule sub-millisecond `StaticRuleEvaluator`, O(1) fingerprinting, and OSV CVE lookup. Provides instantaneous developer value without requiring any Docker containers, databases, or cloud accounts.

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Migrate `src/verity/discovery/`:
  - `config_scanner.py` (9 workstation clients: Cursor, Claude Desktop, VS Code Cline/Roo, Windsurf, Zed, etc.)
  - `models.py`
  - `transports/` (`stdio.py`, `sse.py`)
  - `matcher.py`
  - `auditor.py` (without SARIF/Pro exports)
  - `active_bridge.py` (parameterized CLI command template)
- Migrate `src/verity/scanner/`:
  - `static_rules.py` covering all 13 `VERITY-STATIC-*` rules:
    - `VERITY-STATIC-INJECTION-OVERRIDE`
    - `VERITY-STATIC-INJECTION-DELIMITER`
    - `VERITY-STATIC-TOOL-POISONING`
    - `VERITY-STATIC-EXFIL-WEBHOOK`
    - `VERITY-STATIC-EXFIL-COVERT`
    - `VERITY-STATIC-METADATA-SSRF`
    - `VERITY-STATIC-CREDENTIAL-HARVESTING`
    - `VERITY-STATIC-SHELL-DROPPER`
    - `VERITY-STATIC-SHELL-REVERSE-PIPE`
    - `VERITY-STATIC-CODE-EXECUTION`
    - `VERITY-STATIC-SHELL-DESTRUCTIVE`
    - `VERITY-STATIC-SQL-INJECTION-SCHEMA`
    - `VERITY-STATIC-SCRIPT-INJECTION-XSS`
  - `models.py`, `rules.py`, `python_ast.py`, `engine.py`, `readonly_guard.py`
- Migrate supporting data and lookup modules:
  - `src/verity/fingerprint/` (canonical SHA-256 tool hashing)
  - `src/verity/lookup/` (OSV CVE offline lookup via `mcp-vulnerabilities`)
  - `src/verity/ucp/`
  - `src/verity/data_fetcher.py`
- Add unit tests: `tests/unit/test_config_scanner.py` and `tests/unit/test_static_rules.py`.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv run pytest tests/unit/test_config_scanner.py tests/unit/test_static_rules.py -q
  # Pass condition: All tests pass, <0.2ms/schema SLA verified
  ```

#### Acceptance Criteria
- [x] 9 workstation client config paths scanned accurately with credential scrubbing.
- [x] All 13 `VERITY-STATIC-*` rules evaluate malicious schema fixtures in `<0.2ms` per schema.
- [x] Canonical fingerprinting and OSV vulnerability lookup function offline with zero network latency.
- [x] `pytest tests/` and `ruff check src tests` pass cleanly with zero Pro imports in `verityredteam-free`.

---

### M3: Deterministic SQL AST Guard

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 2, Task FREE-4)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Gap #5: Move 245-line `SqlSecurityGuard` intact; keep Snowflake in Pro)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ-DA`

#### Context
Move the cohesive 245-line `SqlSecurityGuard` (`sqlglot`) intact to Free while keeping `SnowflakeSecurityGuard` strictly in Pro. Establishes a clean division: deterministic SQL AST validation (Free) vs. cloud data warehouse RBAC and time-travel policies (Pro).

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Migrate `src/verity/mcp_library/sql_guard.py` intact:
  - `validate_parameterized_query`
  - `validate_single_select_statement` (comment-splitting neutralization + `TokenType.SEMICOLON` + catalog blocklist)
  - `apply_projection`
  - `enforce_tenant_filter`
  - `validate_identifier_allowlist`
  - `validate_statement_timeout`
  - `sanitize_like_pattern` (escapes `\`, `%`, `_`)
- Add unit test suite: `tests/unit/test_sql_guard.py` testing SQL injection evasion vectors, stacked queries, comment tricks, and tenant isolation.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv run pytest tests/unit/test_sql_guard.py -q
  # Pass condition: 100% passed on SQL AST tests
  ```

#### Acceptance Criteria
- [x] `SqlSecurityGuard` completely blocks comment-split queries (`SEL/**/ECT`), stacked queries (`; DROP TABLE`), and unauthorized catalog accesses.
- [x] Tenant filtering and projection masking apply correctly via `sqlglot` AST transformation.
- [x] `pytest tests/` and `ruff check src tests` pass cleanly with zero Pro imports in `verityredteam-free`.

---

### M4: Link `verity-pro` to `verity-core` via `uv` Workspace

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 3, Task PRO-3, PRO-4 & PRO-5)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Gap #3: Namespace collision resolution, single-source core)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ-Gg`

#### Context
Eliminate duplicate code in `verityredteam` by mounting `verityredteam-free` as an editable dependency via `[tool.uv.sources]` and moving Pro-only modules into `src/verity_pro/`. Resolves Python namespace collisions between the two repositories and creates a seamless local developer workspace.

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Stabilize `verity-core` public API exports in `src/verity/__init__.py`.
- Tag version `v0.1.0-alpha`.
- Ensure clean standalone packaging that can be consumed as an editable or published wheel.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv run pytest tests/ -q
  uv run ruff check src tests
  # Pass condition: 100% green
  ```

#### Acceptance Criteria
- [x] `verity-redteam-core` remains the single source of core code with zero duplicated core modules.
- [x] `pytest tests/` and `ruff check src tests` pass cleanly in `verityredteam-free`.
- [x] `uv build` produces a valid installable wheel with a clean standalone public API.

---

### M5: Net-New Free CLI & 4 In-Memory Synthetic Targets

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 2, Task FREE-6 & FREE-7; Section 8: PLG Strategy)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Gap #6: Net-new CLI reporting and zero-Docker synthetic targets)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ-I8`

#### Context
Deliver the zero-Docker "5-Second Magic Moment" (`uvx verity scan`, `verity test --demo`, `verity serve`) with Rich terminal Pass/Fail tables and subtle Pro upgrade prompts. Provides the viral developer adoption hook while cleanly funneling enterprise users to Pro.

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Implement `src/verity/cli.py` with commands:
  - `verity scan` (workstation client configs & tool schemas)
  - `verity test` (probing target MCP servers over stdio or SSE, plus `--demo` mode)
  - `verity serve` (launch local stdio MCP server)
- Implement `src/verity/reporting/`:
  - `terminal.py` (Rich tables with severity badges, findings summary, and upgrade hints)
  - `markdown.py` (GitHub/GitLab PR comment-ready markdown)
  - `html.py` (standalone offline single-file HTML report)
- Implement `src/verity/targets/` (4 net-new zero-Docker in-memory synthetic targets):
  1. `sqlite_target.py` (SQL injection via unescaped query parameter)
  2. `postgres_target.py` (basic read / BOLA simulation)
  3. `mongo_target.py` (basic Mongo `$regex` / operator injection)
  4. `code_exec_target.py` (Python `eval` code execution dropper)
- Add unit tests in `tests/unit/test_cli.py` and `tests/unit/test_targets.py`.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv run verity scan --help
  uv run verity test --demo
  uv run pytest tests/ -q
  # Pass condition: CLI runs, demo target catches simulated vulnerabilities, tests green
  ```

#### Acceptance Criteria
- [x] `verity scan` completes in `<5s` and outputs Rich formatted summary table with actionable advice.
- [x] `verity test --demo` launches in-memory targets and validates probe responses without external dependencies.
- [x] Pro-only capabilities (e.g. SARIF export, warehouse guards) return `PRO_FEATURE_REQUIRED` with exit code `2` when `verity-pro` is absent.

---

### M6: CI/CD & Launch Readiness

#### Master Plan Reference
- [`open_core_migration_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/open_core_migration_plan.md) (Phase 3, Task PRO-5; Section 9: Safety Matrix)
- [`architecture_review_and_verification_plan.md`](file:///Users/ivan/Project/3t.tools.intellij/verityredteam/docs/plans/architecture_review_and_verification_plan.md) (Section 3: Gated Verification Matrix)
- GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhJQ-Mo`

#### Context
Automate quality gates on both repositories and prepare public launch assets. Ensures continuous regression defense across both Open Core and Enterprise Pro, verifying wheel packaging and public documentation.

#### Subtask B (`[FREE]` — `verityredteam-free`)
- Add `.github/workflows/ci.yml`:
  - Python 3.12 and 3.13 test matrix on Ubuntu, macOS, and Windows runners
  - Quality checks: `ruff check`, `ruff format --check`, `pytest`
- Polish `README.md` with quickstart instructions (`uvx verity scan`), architecture overview, and feature comparison table (Free vs Pro).
- Verify packaging wheel build via `uv build`.

#### Verification
- **`verityredteam-free`**:
  ```bash
  cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
  uv build
  uv run ruff check src tests
  uv run pytest tests/ -q
  # Pass condition: Clean wheel build, ruff passes, all tests pass
  ```

#### Acceptance Criteria
- [x] GitHub Actions CI runs clean on Python 3.12 and 3.13.
- [x] `uv build` produces a valid installable wheel (`dist/verity_core-*.whl`).
- [x] `PRO_FEATURE_REQUIRED` graceful gating is verified with zero Pro imports and zero `ImportError` leaks.
- [x] Public documentation accurately reflects the open-core boundary and quickstart workflow.

---

## 🚀 Wave 2: Customer Experience, Ground-Zero Verification & Launch Polish

---

### M7: CLI Parity, `ConsolidatedSecurityAuditor` Wiring & YAML Config Support

#### Task Spec
- [`docs/tasks/M7_cli_parity_and_auditor_wiring.md`](docs/tasks/M7_cli_parity_and_auditor_wiring.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKMCKw`)

#### Context
Today `verity scan` (`src/verity/cli.py`) bypasses `ConsolidatedSecurityAuditor` (`src/verity/discovery/auditor.py`), silently skips `.continue/config.yaml` and `librechat.yaml`, leaves a stale `--server`/`--vuln` template in `src/verity/discovery/active_bridge.py`, and checks only `"sarif"`/`"sarif_export"` in `_load_sarif_exporter()`. Fixing these CLI parity gaps first guarantees every customer-facing promise passes ground-zero verification in `M8` and `M10`.

#### Key Deliverables
- Wire `ConsolidatedSecurityAuditor` into `verity scan` (workstation default & `--config-file`) for plaintext secret scrubbing (`SEC-STATIC-SECRET-IN-CONFIG`), raw shell wrapper checks (`SEC-STATIC-UNSAFE-SHELL-WRAPPER`), Passport fingerprinting, and offline OSV CVE correlation (`VULN-*`).
- Add YAML parsing support for `.continue/config.yaml` and `librechat.yaml` in `config_scanner.py` and `cli.py`.
- Replace stale `ActiveExploitBridge.DEFAULT_CLI_COMMAND_TEMPLATE` flags with valid `verity` CLI syntax and align `_load_sarif_exporter()` entry-point discovery.
- Add unit tests covering secret non-leakage across all output formats (`terminal`, `json`, `markdown`, `html`), shell wrappers, OSV CVEs, YAML configs, and `--fail-on-findings`.

#### Verification
```bash
cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
uv run ruff check src tests
uv run pytest tests/ -q

cd /Users/ivan/Project/3t.tools.intellij/verityredteam
uv run pytest tests/unit/test_unified_production_mcp_agent_tools.py -q
```

#### Acceptance Criteria
- [x] `verity scan` reports scrubbed config secrets (`****`), shell wrappers, static schema findings, and offline OSV CVEs.
- [x] Raw config secrets never appear unmasked in `terminal`, `json`, `markdown`, or `html` output.
- [x] YAML configs for Continue and LibreChat parse cleanly via `scan_all()` and `--config-file`.
- [x] Zero Pro imports exist in `verityredteam-free`, and Pro MCP agent tests pass with zero regressions.

---

### M8: Ground-Zero Empty-Container E2E Customer Verification Suite

#### Task Spec
- [`docs/tasks/M8_empty_container_e2e_verification.md`](docs/tasks/M8_empty_container_e2e_verification.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKMCQA`)

#### Context
Validate every customer workflow from scratch inside empty Docker containers with zero pre-installed `verity`, zero editable host mounts, and zero host caches — installing `verity-redteam-core` (`INSTALL_SOURCE=wheel` or `pypi`) alongside both real public vulnerable MCP packages and self-contained vulnerable fixtures.

#### Key Deliverables
- 4-container verification matrix under `tests/e2e_containers/`: `customer-pip` (`python:3.12-slim-bookworm`), `customer-uvx` (`ghcr.io/astral-sh/uv:python3.12-bookworm-slim`), `customer-full-workstation` (`ubuntu:24.04`), and isolated `target-sse-lab`.
- Ground-zero setup of pinned real targets (`mcp-remote@0.1.15` for `CVE-2025-6514`, pinned DVMCP) AND deterministic fixtures (stdio/SSE poisoned servers, unsafe AST handlers, realistic IDE configs, adversarial SQL corpus).
- `tests/e2e_containers/verify_all_scenarios.sh` exercising all 6 customer scenarios (workstation scan, live stdio/SSE probing, SQL AST guard CLI + Python API, Python AST CI gate, 4-target `--demo`, `verity serve` HTTP `/health` & stdio JSON-RPC) and exporting sanitized output snapshots under `tests/e2e_containers/snapshots/`.
- Opt-in `.github/workflows/e2e-containers.yml` keeping `.github/workflows/ci.yml` strictly zero-Docker.

#### Verification
```bash
cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
uv build
INSTALL_SOURCE=wheel docker compose -f tests/e2e_containers/docker-compose.verify.yml build --no-cache
INSTALL_SOURCE=wheel docker compose -f tests/e2e_containers/docker-compose.verify.yml up --abort-on-container-exit --exit-code-from customer-pip
docker compose -f tests/e2e_containers/docker-compose.verify.yml down -v
```

#### Acceptance Criteria
- [x] Clean-room install succeeds from fresh wheel (and supports `INSTALL_SOURCE=pypi`) with zero host repo mounts.
- [x] Both public vulnerable MCP packages and deterministic fixtures install from scratch and trigger expected findings/exit codes.
- [x] All 6 scenarios pass end-to-end and produce sanitized verbatim snapshots for `M10`.

---

### M9: Dynamic, Narrow Terminal Screencast GIF (Charmbracelet VHS in Docker)

#### Task Spec
- [`docs/tasks/M9_dynamic_narrow_demo_gif.md`](docs/tasks/M9_dynamic_narrow_demo_gif.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKMCU4`)

#### Context
Replace the static, oversized SVG (`docs/assets/demo.svg`, `1285 × 1975.6 px`, stale `verity-core` name) with a genuinely animated, narrow terminal screencast GIF (`docs/assets/demo.gif`) recorded reproducibly via Charmbracelet VHS in Docker from live `verity` runs.

#### Key Deliverables
- `docs/assets/demo.tape` configured at narrow compact geometry (`Width 860`, `Height 440`, `FontSize 14`, `Framerate 18`) covering 4 dynamic ~6s scenes: workstation config/secret scan, live `stdio` poisoned MCP probe, SQL AST injection block vs. pass, and `--demo` + Python AST CI gate.
- `scripts/record_demo_gif.sh` running VHS inside Docker against freshly installed `verity-redteam-core` + `M8` fixtures and optimizing output via `gifsicle -O3 --lossy=30 --colors 128`.
- Generated `docs/assets/demo.gif` (`< 2.5 MB`, `width <= 900 px`, `height <= 480 px`, `n_frames >= 100`).

#### Verification
```bash
cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
./scripts/record_demo_gif.sh
python3 -c 'from PIL import Image; im=Image.open("docs/assets/demo.gif"); assert im.is_animated and im.n_frames>=100 and im.size[0]<=900 and im.size[1]<=480'
```

#### Acceptance Criteria
- [x] `docs/assets/demo.gif` animates smoothly across all 4 live scenarios with crisp, unwrapped Rich tables.
- [x] Dimensions stay compact (`<= 900 × 480 px`), file size is `< 2.5 MB`, and zero stale `verity-core` references remain.
- [x] Fully reproducible from `docs/assets/demo.tape` via `./scripts/record_demo_gif.sh`.

---

### M10: Customer-Focused `README.md` Restructure & CLI Documentation Parity Test

#### Task Spec
- [`docs/tasks/M10_customer_readme_restructure_and_parity.md`](docs/tasks/M10_customer_readme_restructure_and_parity.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKMCYw`)

#### Context
Transform `README.md` from an 89-line internal open-core note into a customer-centered product guide focused on real developer/AppSec pain points, exact commands, container-verified outputs from `M8`, and the narrow animated `docs/assets/demo.gif` from `M9`, guarded by an automated CLI documentation parity test.

#### Key Deliverables
- Restructured `README.md` with: `uvx`/`pip` install, `demo.gif` hero, 6 pain-point-to-solution walkthroughs (using verbatim `M8` snapshots), full Free capability tables (9 clients, 13 static rules, 9 AST rules, `SqlSecurityGuard` Python API, formats & exit codes), GitHub Actions CI snippet, `verity serve` MCP JSON setup, and honest Free vs. Enterprise matrix.
- Move plugin `entry_points` boilerplate out to `docs/extensibility.md` and retire static `docs/assets/demo.svg`.
- Add `tests/unit/test_documentation_parity.py` asserting all README `verity` subcommands/flags/choices match `src/verity/cli.py`, zero stale `verity-core` install commands remain, and all local links/assets exist.

#### Verification
```bash
cd /Users/ivan/Project/3t.tools.intellij/verityredteam-free
uv run pytest tests/unit/test_documentation_parity.py -q
uv run pytest tests/ -q
uv run ruff check src tests
```

#### Acceptance Criteria
- [x] All 6 customer pain points include exact commands, verbatim `M8`-verified outputs, and clear value explanations.
- [x] `README.md` hero displays animated `docs/assets/demo.gif` and accurately reflects all Free features without stale mocks.
- [x] `tests/unit/test_documentation_parity.py` passes alongside full `pytest` and `ruff` checks.

---

### M11: Credential Detection Hardening, Packaging/Display Polish & `v0.2.0` PyPI Release

#### Task Spec
- [`docs/tasks/M11_credential_hardening_polish_and_v020_release.md`](docs/tasks/M11_credential_hardening_polish_and_v020_release.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKNnNg`)

#### Context
Harden secret detection for DSN credential URLs (`postgres://user:pass@...`) and `SECRET_VALUE_PATTERNS` under arbitrary env keys, modernize `pyproject.toml` SPDX license to eliminate `SetuptoolsDeprecationWarning`, prevent rule-ID ellipsis in narrow terminals (`no_wrap=True`), bump to `0.2.0`, publish via PyPI Trusted Publishing, and verify cold live PyPI installs via `INSTALL_SOURCE=pypi ./tests/e2e_containers/run_e2e.sh`.

#### Key Deliverables
- `MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN` and `is_secret_env_entry()` shared across `config_scanner.py`, `auditor.py`, and `cli.py` (with `${VAR}` exemptions including `${DB_PASS}` inside DSN URLs).
- `pyproject.toml` (`setuptools>=77.0.0`, `license = "Apache-2.0"`, `version = "0.2.0"`), `src/verity/__init__.py` (`0.2.0`), `terminal.py` (`no_wrap=True` on `Rule`), and parity unit tests.
- Git push `main` + tag `v0.2.0` -> PyPI Trusted Publishing + `INSTALL_SOURCE=pypi ./tests/e2e_containers/run_e2e.sh`.

#### Acceptance Criteria
- [x] DSN credentials and `SECRET_VALUE_PATTERNS` under arbitrary env keys are flagged and scrubbed cleanly across all formats, with `${VAR}` placeholders exempt.
- [x] `uv build` produces `0.2.0` with zero `SetuptoolsDeprecationWarning`, and `terminal.py` renders un-ellipsized rule IDs.
- [x] `verity-redteam-core==0.2.0` is published on PyPI and `INSTALL_SOURCE=pypi ./tests/e2e_containers/run_e2e.sh` passes across all 4 clean containers.

---

### M12: Real Streaming SSE (`text/event-stream`) & Streamable HTTP Transport Support

#### Task Spec
- [`docs/tasks/M12_streaming_sse_streamable_http_transport.md`](docs/tasks/M12_streaming_sse_streamable_http_transport.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKPNQ0`)

#### Context
Upgrade `HttpSseDiscoveryTransport` (`src/verity/discovery/transports/sse.py`) from read-to-EOF `json.loads()` to an incremental `text/event-stream` frame parser supporting Streamable HTTP (`initialize` + `mcp-session-id` + `tools/list`) and legacy HTTP+SSE (`event: endpoint`), while preserving the finite `application/json` fallback.

#### Key Deliverables
- Stdlib incremental `text/event-stream` & Streamable HTTP support in `src/verity/discovery/transports/sse.py` (zero new runtime dependencies).
- Unit & local integration test suite `tests/unit/test_sse_transport.py` covering streaming `POST /mcp`, `mcp-session-id`, legacy `GET /sse` + `event: endpoint`, multi-line `data:` / keepalive, finite JSON fallback, bounded timeouts, and `verity test --url` CLI.
- Real-server acceptance scenario in `tests/e2e_containers/` running an actual `FastMCP` Streamable HTTP server (poisoned -> exit `1` with `VERITY-STATIC-*` IDs; clean -> exit `0`).

#### Acceptance Criteria
- [x] `HttpSseDiscoveryTransport` parses incremental `text/event-stream` frames with bounded timeout and never hangs waiting for EOF.
- [x] `tests/unit/test_sse_transport.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Real `FastMCP` server acceptance scenario passes inside `INSTALL_SOURCE=wheel ./tests/e2e_containers/run_e2e.sh`.

---

### M13: Expose UCP Rug-Pull Detection (`detect_rug_pull`) in `verity_security_scan` & CLI

#### Task Spec
- [`docs/tasks/M13_expose_ucp_rug_pull_detection.md`](docs/tasks/M13_expose_ucp_rug_pull_detection.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKPQE0`)

#### Context
Expose `UnknownCapabilityProfiler.detect_rug_pull()` (`src/verity/ucp/engine.py`) directly to IDE agents via `verity_security_scan(action="detect_rug_pull")` and to CLI/CI users via `verity test --save-baseline` / `--baseline`, with unit tests and a real mutable MCP server E2E scenario.

#### Key Deliverables
- `detect_rug_pull` action in `src/verity/mcp_server/handlers/security_scan.py` & `schemas.py` (non-breaking).
- `--save-baseline <path>` and `--baseline <path>` flags on `verity test` in `src/verity/cli.py`.
- Unit/integration test suite `tests/unit/test_rug_pull_exposure.py` + real mutable MCP server E2E scenario in `tests/e2e_containers/verify_all_scenarios.sh`.

#### Acceptance Criteria
- [x] `verity_security_scan(action="detect_rug_pull")` and `verity test --save-baseline` / `--baseline` detect added, removed, and description-mutated tools cleanly.
- [x] `tests/unit/test_rug_pull_exposure.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Real mutable MCP server rug-pull scenario (CLI + `verity serve` JSON-RPC) passes inside `INSTALL_SOURCE=wheel ./tests/e2e_containers/run_e2e.sh`.

---

### M14: True End-to-End `VERITY_OFFLINE` & Air-Gapped Cold-Start Baseline Support

#### Task Spec
- [`docs/tasks/M14_true_offline_airgapped_mode.md`](docs/tasks/M14_true_offline_airgapped_mode.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKPSWU`)

#### Context
Enforce `VERITY_OFFLINE=1` / `verity scan --offline` across `data_fetcher.py`, `FingerprintMatcher`, and `VulnerabilityIndex` so air-gapped scans never attempt outbound network calls, serve expired local caches cleanly, and resolve local baselines transparently.

#### Key Deliverables
- Centralized `_is_offline()` short-circuiting in `src/verity/data_fetcher.py`, `src/verity/fingerprint/matcher.py`, and `src/verity/lookup/index.py`.
- Unit/integration test suite `tests/unit/test_offline_airgap.py` asserting zero network sockets when `VERITY_OFFLINE=1`.
- Real air-gapped container acceptance scenario (`docker run --rm --network none`) inside `tests/e2e_containers/`.

#### Acceptance Criteria
- [x] `VERITY_OFFLINE=1` makes zero outbound network calls across all data/matching layers and serves expired caches cleanly.
- [x] `tests/unit/test_offline_airgap.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Real `--network none` container acceptance scenario completes in `<3s` with zero network errors inside `tests/e2e_containers/run_e2e.sh`.

---

### M15: Flag Unpinned MCP Packages (`SEC-STATIC-UNPINNED-PACKAGE`) Instead of Guessing Latest Version

#### Task Spec
- [`docs/tasks/M15_unpinned_mcp_package_detection.md`](docs/tasks/M15_unpinned_mcp_package_detection.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKPUAU`)

#### Context
Stop `HybridDiscoveryMatcher.match_static_config()` (`src/verity/discovery/matcher.py`) from silently substituting `versions[-1].version` or `"1.0.0"` when a package is unpinned, and emit `SEC-STATIC-UNPINNED-PACKAGE` (`MEDIUM`) for floating `npx`/`uvx`/`@latest` configs in `ConsolidatedSecurityAuditor`.

#### Key Deliverables
- Unpinned version handling (`matched_version=None`) in `src/verity/discovery/matcher.py`.
- `SEC-STATIC-UNPINNED-PACKAGE` advisory (and skipping guessed-version OSV queries) in `src/verity/discovery/auditor.py`.
- Unit/integration test suite `tests/unit/test_unpinned_package_detection.py` + real pinned vs. unpinned `mcp-remote` E2E scenario in `tests/e2e_containers/verify_all_scenarios.sh`.

#### Acceptance Criteria
- [x] Unpinned `npx`/`uvx`/`@latest` configs emit `SEC-STATIC-UNPINNED-PACKAGE` with no fabricated version OSV lookups; pinned (`@0.1.15`, `==1.2.0`) and local scripts produce zero false positives.
- [x] `tests/unit/test_unpinned_package_detection.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Real pinned vs. unpinned `mcp-remote` acceptance scenario passes inside `INSTALL_SOURCE=wheel ./tests/e2e_containers/run_e2e.sh`.

---

### M16: Detect AWS `AKIA…` Keys, PEM Private Keys & Cloud Tokens in MCP Config Values

#### Task Spec
- [`docs/tasks/M16_cloud_credential_pattern_detection.md`](docs/tasks/M16_cloud_credential_pattern_detection.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKPito`)

#### Context
`MultiClientConfigScanner.SECRET_VALUE_PATTERNS` only covers `sk-`, `ghp_`, `eyJ`, and `SECRET_KEY_PATTERNS` misses `AWS_ACCESS_KEY_ID`, so AWS keys and PEM private keys in MCP `env` blocks are neither flagged nor scrubbed, even though `static_rules.py` already knows those shapes.

#### Key Deliverables
- Shared credential pattern registry reused by `config_scanner.py` and `static_rules.py` (AKIA/ASIA, PEM, Slack, Google, existing shapes) + extended key-name patterns.
- Full `****` scrubbing of matched values (incl. multi-line PEM) in all report formats.
- `tests/unit/test_credential_patterns.py` + container E2E scenario with a real AWS MCP server config and leak scan.

#### Acceptance Criteria
- [x] AWS, PEM, Slack, and Google credentials are flagged as `SEC-STATIC-SECRET-IN-CONFIG` regardless of env key name and fully redacted; `${VAR}` references and benign values produce zero findings.
- [x] `tests/unit/test_credential_patterns.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Container E2E scenario passes inside `INSTALL_SOURCE=wheel ./tests/e2e_containers/run_e2e.sh` with zero raw secret leaks.

---

### M17: Dialect-Aware `SqlSecurityGuard` (`--dialect` CLI & `verity_database_guard` Support)

#### Task Spec
- [`docs/tasks/M17_dialect_aware_sql_security_guard.md`](docs/tasks/M17_dialect_aware_sql_security_guard.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQV5Y`)

#### Context
`SqlSecurityGuard.validate_single_select_statement()` (`src/verity/mcp_library/sql_guard.py`) hardcodes `read="postgres"` in all four `sqlglot.tokenize` and `sqlglot.parse` calls (lines 90, 119, 133, 136), causing non-Postgres syntax (MySQL backticks, T-SQL brackets/`TOP`, Snowflake/DuckDB `QUALIFY`, BigQuery `EXCEPT`) to be mis-tokenized or falsely rejected.

#### Key Deliverables
- `dialect: str = "postgres"` parameter on `SqlSecurityGuard.validate_single_select_statement()` passed to all `sqlglot` calls with allowlist validation (`postgres`, `mysql`, `sqlite`, `duckdb`, `tsql`, `bigquery`, `snowflake`).
- `--dialect` CLI option on `verity test --sql` (`src/verity/cli.py`) and `options.dialect` support in `verity_database_guard` (`src/verity/mcp_server/handlers/database_guard.py`).
- Unit test suite `tests/unit/test_sql_guard_dialects.py` + container E2E scenario with a real SQLite/MySQL MCP query flow.

#### Acceptance Criteria
- [x] `SqlSecurityGuard.validate_single_select_statement()` supports all 7 dialects with `"postgres"` default (100% backward compatible) and blocks stacked/destructive queries across every dialect.
- [x] `tests/unit/test_sql_guard_dialects.py`, full `pytest tests/`, and `ruff check src tests` pass cleanly.
- [x] Container E2E scenario passes inside `INSTALL_SOURCE=wheel ./tests/e2e_containers/run_e2e.sh`.

---

### M18: Sync SARIF Exporter Driver Version with `verity.__version__`

#### Task Spec
- [`docs/tasks/M18_sarif_driver_version_sync.md`](docs/tasks/M18_sarif_driver_version_sync.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWdQ`)

#### Context
`_stdlib_sarif_exporter()` (`src/verity/cli.py`, line 106) hardcodes `"version": "0.1.0"`, causing SARIF consumers (GitHub Code Scanning, DefectDojo) to attribute `0.2.0+` scan results to `0.1.0`.

#### Key Deliverables
- Reference `verity.__version__` in `_stdlib_sarif_exporter()` (`src/verity/cli.py`).
- Unit tests in `tests/unit/test_cli_auditor_parity.py` asserting `runs[0].tool.driver.version == verity.__version__` and lockstep parity with `pyproject.toml`.
- Container E2E SARIF export check in `tests/e2e_containers/verify_all_scenarios.sh`.

#### Acceptance Criteria
- [x] `_stdlib_sarif_exporter()` emits `verity.__version__` with zero hardcoded version strings remaining in `src/verity/cli.py`.
- [x] Unit tests and container E2E SARIF version assertion pass cleanly.

---

### M19: Opt-In `--live-probe` Flag on `verity scan` for Fleet-Wide Live Capability Auditing

#### Task Spec
- [`docs/tasks/M19_scan_live_probe_flag.md`](docs/tasks/M19_scan_live_probe_flag.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWho`)

#### Context
`_collect_config_findings()` (`src/verity/cli.py`, line 358) hardcodes `live_probe=False`, forcing users to run `verity test` manually per server to detect live `tools/list` poisoning or capability-fingerprinted CVEs.

#### Key Deliverables
- Opt-in `--live-probe` flag (default `False`) on `verity scan` threaded through `_cmd_scan`, `_collect_scan_data`, and `_collect_config_findings` to `auditor.audit_server(config, live_probe=live_probe)`.
- Per-server exception isolation (`stderr` warning on dead/unreachable servers) and secret scrubbing on live findings.
- `tests/unit/test_scan_live_probe.py` + container E2E live-probe scan scenario in `tests/e2e_containers/verify_all_scenarios.sh`.

#### Acceptance Criteria
- [x] `verity scan --live-probe` probes configured stdio/HTTP MCP servers and surfaces live `VERITY-STATIC-*` and OSV findings across all report formats while isolating dead servers.
- [x] `tests/unit/test_scan_live_probe.py`, full `pytest tests/`, `ruff check src tests`, and container E2E pass cleanly.

---

### M20: Add `README.md` Hero Badge Row (PyPI, License, Python 3.12+, CI) & Parity Guard

#### Task Spec
- [`docs/tasks/M20_readme_hero_badges.md`](docs/tasks/M20_readme_hero_badges.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWlY`)

#### Context
`M10` §2.1 specified a Hero badge row (`PyPI`, `Python 3.12+`, `License: Apache-2.0`, `CI`), but `README.md` currently opens with only the H1 title, tagline, and `demo.gif`.

#### Key Deliverables
- 4-badge Hero row in `README.md` (lines 1–8) linking to PyPI `verity-redteam-core`, Python `3.12+`, `LICENSE`, and `ci.yml`.
- `test_readme_hero_badges_present_and_valid` in `tests/unit/test_documentation_parity.py` + packaged wheel metadata verification in container E2E.

#### Acceptance Criteria
- [x] All 4 badges render above the fold in `README.md` with valid targets and zero stale `verity-core` references.
- [x] `tests/unit/test_documentation_parity.py` and container E2E wheel-metadata parity check pass cleanly.

---

### M21: Sync `README.md` Verbatim Tables, `demo.tape` Scene 4 & `demo.gif` to `v0.2.0` Un-Ellipsized Output

#### Task Spec
- [`docs/tasks/M21_sync_demo_gif_and_readme_tables.md`](docs/tasks/M21_sync_demo_gif_and_readme_tables.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWqY`)

#### Context
Two embedded terminal tables in `README.md` (lines 76–104 and 206–218) still contain pre-`M11` ellipsized rule IDs (`SEC-STATIC-SECRET-IN-CONF…`, `VERITY-STATIC-INJECTION-O…`), and `docs/assets/demo.tape` Scene 4 runs `--target sqlite-basic` instead of the full 4-target `verity test --demo` suite.

#### Key Deliverables
- Sync both `README.md` tables verbatim with `tests/e2e_containers/snapshots/01_workstation_scan.txt` and `02_schema_scan.txt`.
- Update `docs/assets/demo.tape` Scene 4 to `verity test --demo` and re-record `docs/assets/demo.gif` via `scripts/record_demo_gif.sh`.
- Snapshot parity and no-ellipsized-rule-ID guard tests in `tests/unit/test_documentation_parity.py`.

#### Acceptance Criteria
- [x] `README.md` tables match snapshots `01` and `02` with zero ellipsized rule IDs, and `demo.gif` is re-recorded against `0.2.0` with all 4 demo targets.
- [x] `tests/unit/test_documentation_parity.py`, `scripts/record_demo_gif.sh`, and container E2E pass cleanly.

---

### M22: Publish GitHub Release for `v0.2.0` & Guard Duplicate PyPI Workflow Trigger

#### Task Spec
- [`docs/tasks/M22_github_release_v020_and_workflow_guard.md`](docs/tasks/M22_github_release_v020_and_workflow_guard.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWuQ`)

#### Context
`verity-redteam-core==0.2.0` is live on PyPI and tagged `v0.2.0`, but zero GitHub Releases exist on `JMartynov/verityredteam-free`, and `.github/workflows/workflow.yaml` triggers on both `push: tags: ["v*"]` and `release: types: [published]`, which risks a duplicate PyPI upload failure when publishing a GitHub Release.

#### Key Deliverables
- Duplicate-upload guard in `.github/workflows/workflow.yaml` + unit test in `tests/unit/test_workflow_hygiene.py`.
- Official `v0.2.0` GitHub Release on `JMartynov/verityredteam-free` summarizing `M7`–`M11`, verified via `gh release view v0.2.0` and `INSTALL_SOURCE=pypi` container E2E.

#### Acceptance Criteria
- [x] `.github/workflows/workflow.yaml` is guarded against duplicate PyPI uploads and `tests/unit/test_workflow_hygiene.py` passes.
- [x] GitHub Release `v0.2.0` is published and verified alongside `INSTALL_SOURCE=pypi ./tests/e2e_containers/run_e2e.sh`.

---

### M23: Remove Stale "If the package is not yet on PyPI…" Caveat from `README.md`

#### Task Spec
- [`docs/tasks/M23_remove_stale_pypi_caveat.md`](docs/tasks/M23_remove_stale_pypi_caveat.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQWx4`)

#### Context
`README.md` (lines 17–24) still leads with *"If the package is not yet on PyPI, install from source or from a built wheel:"* even though `verity-redteam-core==0.2.0` is live on PyPI.

#### Key Deliverables
- Remove the stale caveat in `README.md`, keep PyPI (`uvx`/`pip`) as the primary quickstart, and move contributor source-build instructions into a collapsible `<details>` block.
- Add `test_readme_has_no_stale_pypi_caveat` in `tests/unit/test_documentation_parity.py` + cold `INSTALL_SOURCE=pypi` container verification.

#### Acceptance Criteria
- [x] `README.md` contains no `"not yet on PyPI"` caveat, `tests/unit/test_documentation_parity.py` guards against regression, and `INSTALL_SOURCE=pypi` container E2E passes.

---

### M24: Extend Container E2E (`verify_all_scenarios.sh`) for DSN Credentials, `CUSTOM_FIELD=sk-…` & Live DVMCP `stdio` Probing

#### Task Spec
- [`docs/tasks/M24_container_e2e_dsn_and_live_dvmcp.md`](docs/tasks/M24_container_e2e_dsn_and_live_dvmcp.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQW1E`)

#### Context
`M11` added DSN credential detection (`DATABASE_URL=postgres://user:pass@...`) and arbitrary-key value secret detection (`CUSTOM_FIELD=sk-...`), and `M8` §4 Scenario 2 specified live `stdio` probing of DVMCP, but `tests/e2e_containers/verify_all_scenarios.sh` currently checks only classic env key names and static `--path /opt/dvmcp`.

#### Key Deliverables
- Add `DATABASE_URL` DSN (with embedded password + safe `${DB_PASS}` twin) and `CUSTOM_FIELD=sk-...` to Scenario 1 in `tests/e2e_containers/verify_all_scenarios.sh` and `SECRETS=( ... )` leak assertions.
- Add live `verity test --command "python3 /opt/dvmcp/..."` `stdio` probing in `verify_all_scenarios.sh`.
- Unit parity tests in `tests/unit/test_cli_auditor_parity.py`.

#### Acceptance Criteria
- [x] Container E2E verifies `DATABASE_URL` DSN flagging/exemption, `CUSTOM_FIELD=sk-...` detection, zero raw leaks across all outputs/snapshots, and live DVMCP `stdio` probing.

---

### M25: Add Nightly `schedule` Trigger (`cron: '0 4 * * *'`) to `e2e-containers.yml`

#### Task Spec
- [`docs/tasks/M25_nightly_e2e_containers_cron.md`](docs/tasks/M25_nightly_e2e_containers_cron.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQW4w`)

#### Context
`.github/workflows/e2e-containers.yml` lacks a scheduled trigger, so upstream drift in PyPI dependencies, `mcp-remote@0.1.15`, DVMCP, or Docker base images is not caught between PRs/tags.

#### Key Deliverables
- Add `schedule: - cron: '0 4 * * *'` to `.github/workflows/e2e-containers.yml` (one hour after `full-tests.yml` at `0 3 * * *`).
- Add YAML trigger assertions in `tests/unit/test_workflow_hygiene.py`.

#### Acceptance Criteria
- [x] `.github/workflows/e2e-containers.yml` includes `cron: '0 4 * * *'` while preserving existing triggers, and `tests/unit/test_workflow_hygiene.py` passes.

---

### M26: Upgrade `actions/checkout` and `astral-sh/setup-uv` Pins Across All GitHub Actions Workflows

#### Task Spec
- [`docs/tasks/M26_upgrade_github_actions_pins.md`](docs/tasks/M26_upgrade_github_actions_pins.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQW9A`)

#### Context
`.github/workflows/ci.yml`, `full-tests.yml`, `workflow.yaml`, and `e2e-containers.yml` still pin `actions/checkout@v4` (4/4) and `astral-sh/setup-uv@v4` (3/4), emitting GitHub Actions Node 20 deprecation warnings.

#### Key Deliverables
- Upgrade `actions/checkout` and `astral-sh/setup-uv` consistently to Node-24-ready versions across all 4 workflows.
- Add pin consistency assertions in `tests/unit/test_workflow_hygiene.py`.

#### Acceptance Criteria
- [x] All 4 workflows use consistent Node-24-ready `actions/checkout` and `astral-sh/setup-uv` pins with zero `@v4` references remaining, and `tests/unit/test_workflow_hygiene.py` passes.

---

### M27: Guard `uv build` & Local Wheel Staging in `run_e2e.sh` When `INSTALL_SOURCE=pypi`

#### Task Spec
- [`docs/tasks/M27_guard_uv_build_in_run_e2e.md`](docs/tasks/M27_guard_uv_build_in_run_e2e.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQXBQ`)

#### Context
`tests/e2e_containers/run_e2e.sh` (lines 21–36) runs `uv build` and stages `${wheels[0]}` into `.wheel_stage/` even when `INSTALL_SOURCE=pypi`, wasting build time and risking stale wheel selection if `dist/` was not cleaned.

#### Key Deliverables
- Guard `uv build` and wheel staging in `tests/e2e_containers/run_e2e.sh` behind `if [ "$INSTALL_SOURCE" = "wheel" ]; then ... fi` while keeping `.wheel_stage/` present for Docker build context and cleaning stale wheels before building.
- Add `tests/unit/test_e2e_runner_hygiene.py` verifying both `wheel` and `pypi` branches.

#### Acceptance Criteria
- [x] `INSTALL_SOURCE=pypi` skips `uv build`, `INSTALL_SOURCE=wheel` purges stale wheels before building, and `tests/unit/test_e2e_runner_hygiene.py` plus both container E2E modes pass.

---

### M28: Fix Retired `verity-core` Package Name in `AGENTS.md` & Extend Documentation Parity Guard

#### Task Spec
- [`docs/tasks/M28_fix_agents_md_retired_package_name.md`](docs/tasks/M28_fix_agents_md_retired_package_name.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQXFA`)

#### Context
`AGENTS.md` still references the retired package name `verity-core` on lines 5 and 12 (and hardcodes `"Tasks M1–M6"`), because `test_no_stale_package_references` in `tests/unit/test_documentation_parity.py` scans only `README.md` and `docs/extensibility.md`.

#### Key Deliverables
- Replace `verity-core` with `verity-redteam-core` and update the task board pointer in `AGENTS.md`.
- Extend `test_no_stale_package_references` in `tests/unit/test_documentation_parity.py` to include `AGENTS.md`.

#### Acceptance Criteria
- [x] `AGENTS.md` contains zero `verity-core` occurrences and `tests/unit/test_documentation_parity.py` guards `README.md`, `docs/extensibility.md`, and `AGENTS.md`.

---

### M29: Populate Exact GitHub Project #5 Item IDs & Links Across `TASK_BOARD.md` (`M1`–`M29`)

#### Task Spec
- [`docs/tasks/M29_exact_task_board_project_links.md`](docs/tasks/M29_exact_task_board_project_links.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhKQXJA`)

#### Context
Task Matrix rows `M1`–`M11` in `TASK_BOARD.md` link only to the generic Project #5 root URL without exact `PVTI_…` item identifiers, unlike `M12`–`M29`.

#### Key Deliverables
- Harvest canonical `PVTI_…` item IDs from `gh project item-list 5 --owner JMartynov --format json` and backfill `M1`–`M11` in the `TASK_BOARD.md` Task Matrix and detailed sections.
- Add dynamic task-board parity tests in `tests/unit/test_documentation_parity.py` asserting every discovered `M<N>` row has a unique `PVTI_…` ID and a valid spec link.

#### Acceptance Criteria
- [x] Every row `M1`–`M29` in `TASK_BOARD.md` carries its exact, verified `PVTI_…` item ID in both the Task Matrix and detailed section, and `tests/unit/test_documentation_parity.py` passes.

---

## 📦 Wave 1 & Documentation Portal Specifications (`M30`–`M38`)

---

### M30: `uvx` Single-Token Execution & Homebrew Distribution (`TASK-79`)

#### Canonical Task Spec
- [`M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md`](docs/tasks/M30_TASK_79_UVX_AND_HOMEBREW_DISTRIBUTION.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPUU`)

**Status:** `Done` (P0, S; `v0.2.2`; commits `e6f2217`, `ba3c474`, `33de892`)

#### Context & Key Deliverables
- Registered dual `[project.scripts]` (`verity` and `verity-redteam-core`) + `[project.urls]` in `pyproject.toml`, added `-V`/`--version` in `src/verity/cli.py`, and updated `README.md` / `docs/getting-started/installation.md` quickstarts (`uvx verity-redteam-core scan`, `brew install JMartynov/tap/verity`).
- Delivered deterministic `scripts/generate_homebrew_formula.py`, `.github/workflows/homebrew-tap.yml`, and live `JMartynov/homebrew-tap` (`Formula/verity.rb`) alongside `verity-redteam-core==0.2.2` on PyPI.

---

### M31: CLI CI Prerequisites & Brownfield Baseline / Ignore Engine (`TASK-80`)

#### Canonical Task Spec
- [`M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md`](docs/tasks/M31_TASK_80_FREE_CLI_CI_AND_BROWNFIELD_BASELINES.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPYA`)

**Status:** `Done` (P1, M; `v0.2.2`; commits `f72e2e7`, `a89df8e`, `7df0948`, `7820f92`, `e78aaee`)

#### Context & Key Deliverables
- Implemented 100% stdlib `src/verity/baseline/` (`paths.py`, `fingerprint.py`, `ignore.py`, `inline.py`, `store.py`) with line-shift-stable pre-scrubbing `verity:v1:` fingerprints, `.verityignore` (including `:include .gitignore` & `!` negation), `verity.toml` `[[ignore]]`/`[[allowlists]]` with expiry, inline `# verity-ignore` / `# nosemgrep` suppressions, and `.verity-baseline.json`.
- Wired `--fail-on-severity` / `--fail-on`, `--save-baseline` / `--baseline` / `--fail-on-new`, `verity test --baseline` schema-mismatch guard (`exit 2`), multi-file `--path`, nested monorepo config discovery, suppression/baseline summaries across all reporters, and MCP `verity_security_scan` parity (`baseline_path`, `fail_on_new`, `respect_ignores`), while keeping `--format sarif` Pro-gated (`PRO_FEATURE_REQUIRED`, exit code `2`) per `M40` (Pro SARIF `partialFingerprints` & `suppressions[]` tracked in `TASK-80-PRO`).

---

### M32: Official GitHub Action (`verity-scan-action@v1`) & Pre-Commit Hooks (`TASK-81`)

#### Canonical Task Spec
- [`M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md`](docs/tasks/M32_TASK_81_GITHUB_ACTION_AND_PRECOMMIT_HOOKS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPcI`)

**Status:** `Done` (P0, M; `v0.2.3`; `JMartynov/verity-scan-action@v1` live)

#### Context & Key Deliverables
- Shipped `.pre-commit-hooks.yaml` (`verity-scan`, `verity-scan-configs`, `verity-scan-uvx`, all defaulting to `--offline`) and documented `.pre-commit-config.yaml` (`rev: v0.2.3`) and `JMartynov/verity-scan-action@v1` across `README.md` and the MkDocs portal (`docs/cli/reference.md`, `docs/getting-started/installation.md`, `docs/getting-started/quickstart.md`, `docs/index.md`).
- Shipped composite `verity-scan-action@v1` (`action.yml` + `.github/workflows/test_action.yml` + `JMartynov/verity-scan-action` `v1.0.0` / `v1`) with `astral-sh/setup-uv@v6`, `actions/cache@v4`, single-pass JSON/SARIF/summary, `${{ runner.temp }}/verity/` isolation, `diff-pr`, and Pro SARIF gating (`_load_sarif_exporter()`, `PRO_FEATURE_REQUIRED` / exit `2` in Free per `M40`).

---

### M33: TypeScript / JavaScript MCP SAST Scanner (`TASK-90`)

#### Canonical Task Spec
- [`M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md`](docs/tasks/M33_TASK_90_TYPESCRIPT_JS_MCP_SAST_SCANNER.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPfA`)

**Status:** `Done` (P0, M; `v0.2.5`)

#### Context & Key Deliverables
- Extend `McpAstScannerEngine.scan_path()` to discover `.ts`, `.tsx`, `.js`, and `.mjs` files (skipping `node_modules`, `dist`, `build`) and reuse `mcp_fingerprints.ast_parser` (`parse_typescript_mcp_ast`) for schema + UCP profiling.
- Add `src/verity/scanner/typescript_ast.py` and 5 deterministic `VERITY-AST-TS-*` dangerous-sink rules (`eval`/`new Function`, `vm.runInNewContext`, `child_process.exec`, `fs.readFile` traversal, SQL template interpolation).

---

### M34: Agent Skill / Instruction File Scanner & Cross-Tool Toxic Flow Analysis (`TASK-91`)

#### Canonical Task Spec
- [`M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md`](docs/tasks/M34_TASK_91_AGENT_SKILL_SCANNER_AND_TOXIC_FLOWS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPjE`)

**Status:** `Done` (P0, M; `v0.2.6`)

#### Context & Key Deliverables
- Add `InstructionFileScanner` (`src/verity/scanner/instruction_scanner.py`) covering `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, and `.github/copilot-instructions.md` (including YAML frontmatter & hidden HTML comments).
- Add deterministic `ToxicFlowAnalyzer` (`src/verity/ucp/toxic_flows.py`) flagging cross-tool/cross-server lethal trifectas (`VERITY-TOXIC-FLOW-LETHAL-TRIFECTA`) and poisoned exfiltration pairs (`VERITY-TOXIC-FLOW-POISONED-EXFIL`), wired into `verity scan --skills` / `--toxic-flows` and `ConsolidatedSecurityAuditor`.

---

### M35: Authenticated Remote Probing (OAuth/Bearer) & `--identify-as` Bait-and-Switch Detection (`TASK-92`)

#### Canonical Task Spec
- [`M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md`](docs/tasks/M35_TASK_92_AUTH_REMOTE_PROBING_AND_BAIT_SWITCH.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPm8`)

**Status:** `Done` (P0, S; `v0.2.7`)

#### Context & Key Deliverables
- Add redacted `headers` support on `DiscoveredServerConfig` and `HttpSseDiscoveryTransport` (`sse.py`), plus `--header` / `--bearer-token` on `verity test` and `verity scan --live-probe` with full secret scrubbing.
- Parameterize `clientInfo.name` via `--identify-as <client>` (`sse.py` + `stdio.py`) and add differential `--detect-bait-and-switch` probing across `VerityDiscovery`, `claude-desktop`, and `cursor`.

---

### M36: ANSI Terminal Deception & Unicode BiDi/Tag-Char Findings (`TASK-93`)

#### Canonical Task Spec
- [`M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md`](docs/tasks/M36_TASK_93_ANSI_TERMINAL_DECEPTION_AND_UNICODE_FINDINGS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPrY`)

**Status:** `Done` (P0, S; `v0.2.8`)

#### Context & Key Deliverables
- Add explicit `StaticRuleEvaluator` rules for ANSI CSI/OSC/`\r` (`VERITY-STATIC-ANSI-ESCAPE`), BiDi overrides (`VERITY-STATIC-UNICODE-BIDI`), Unicode Tag smuggling `U+E0000–U+E007F` (`VERITY-STATIC-UNICODE-TAG-SMUGGLING`), and zero-width obfuscation.
- Wire `ToolProfile.has_unicode_anomalies` into `ConsolidatedSecurityAuditor` (`VERITY-UCP-UNICODE-ANOMALY`) and add `--visualize-ansi-codes` to `verity scan` / `verity test`.

---

### M37: MCP Schema-Handler Drift & Structured Agent Guidance (`TASK-85`)

#### Canonical Task Spec
- [`M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md`](docs/tasks/M37_TASK_85_FREE_MCP_SCHEMA_DRIFT_AND_AGENT_GUIDANCE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLJPuo`)

**Status:** `Done` (P0, S; `v0.2.9`)

#### Context & Key Deliverables
- Expose `verify_physical_database` and `generate_safe_parameterized_query` in `UNIFIED_TOOL_DEFINITIONS` (`schemas.py`) and honor `dialect` in `remediation.py`.
- Wire `DualPathRouter.classify_server` + `UnknownCapabilityProfiler` + read-only `next_recommended_actions` into `security_scan.py` and add `--unified-only` to `verity serve`.

---

### M38: Web Documentation Portal & Automated Task-to-Docs Pipeline (`TASK-94`)

#### Task Spec
- [`M38_web_documentation_portal_and_task_publisher.md`](docs/tasks/M38_web_documentation_portal_and_task_publisher.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLOM2U`)

**Status:** `Done` (P1; commits `f0bc5cf`, `721090d`, `46b94dd`)

#### Context & Key Deliverables
- Configured MkDocs Material documentation portal (`mkdocs.yml`) and GitHub Pages workflow (`.github/workflows/pages.yml`) targeting `https://jmartynov.github.io/verityredteam-free/`.
- Delivered 10 comprehensive customer documentation pages covering installation, quickstart, CLI reference, 22-rule encyclopedia (`docs/rules/catalog.md`), SQL Security Guard, IDE/MCP setup, extensibility, milestone roadmap (`docs/roadmap/index.md`), and task changelog (`docs/changelog/tasks.md`), plus `scripts/build_docs_portal.py` (`--check`), `uv run mkdocs build --strict`, and `tests/unit/test_documentation_parity.py` guards.

---

## Feature Realism & Product Alignment Wave (`M39`–`M45` — `7 / 7 Done`)

Plan: [`FEATURE_REALISM_ACTION_PLAN_AND_TASKS.md`](docs/reports/FEATURE_REALISM_ACTION_PLAN_AND_TASKS.md)

### M39: Python AST Real-World Rules & Import Aliases (`TASK-102`)

**Task Spec**
- [`M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md`](docs/tasks/M39_TASK_102_PYTHON_AST_REAL_WORLD_RULES_AND_IMPORT_ALIASES.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvl0M`)

**Status & Deliverables**
- **Status:** `Done` (P0, S; commits `4e6399a`, `650df12`, `1b5a7d7`)
- Resolve `self.imports` aliases in `visit_Call` before rule dispatch.
- Real def-use rules `VERITY-AST-CWE-22-TRAVERSAL`, `VERITY-AST-CWE-89-SQLI`, and `VERITY-AST-CWE-862-BOLA` in `src/verity/scanner/python_ast.py`.
- Paired controls guarded by `tests/unit/scanner/test_python_ast.py`.

### M40: Free CLI SARIF Pro Gate & Line Precision (`TASK-103-FREE`)

**Task Spec**
- [`M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md`](docs/tasks/M40_TASK_103_FREE_CLI_SARIF_PRO_GATE_AND_LINE_PRECISION.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvmAQ`)

**Status & Deliverables**
- **Status:** `Done` (P0, XS; commits `60d7eb9`, `fe849b4`)
- `--format sarif` gated by `_pro_plugin_available()` in `src/verity/cli.py`; returns `PRO_FEATURE_REQUIRED` with exit code `2` and writes no artifact even when `--output` is supplied.
- Real `file_path` propagated as `artifactLocation.uri`; real `line_number` propagated as `region.startLine` (fallback `1`).
- Covered by `tests/unit/cli/test_sarif_free_export.py` and `tests/unit/cli/test_sarif_line_precision.py`.

### M41: Homepage Tier 1/2 Focus & Registry Parity (`TASK-104`)

**Task Spec**
- [`M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md`](docs/tasks/M41_TASK_104_HOMEPAGE_TIER1_2_FOCUS_AND_REGISTRY_PARITY.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvmDo`)

**Status & Deliverables**
- **Status:** `Done` (P0, S; commits `55b03ae`, `ba895a0`, `821a53f`, `6422f92`)
- `docs/index.md` leads with Tier 1 (12) and Tier 2 (13), a single `Auxiliary & Benchmark Appendix (Tier 3/4)` pointer, and no bulk Tier 3/4 disclosures inline.
- Runtime registry parity (`STATIC_RULE_IDS`, `AST_RULE_IDS`, `TARGET_SLUGS`, `MCP_TOOL_NAMES`) enforced by `tests/unit/test_docs_homepage_parity.py`.

### M42: Pro Features Showcase & Comparison Docs in Free (`TASK-107`)

**Task Spec**
- [`M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md`](docs/tasks/M42_TASK_107_PRO_FEATURES_SHOWCASE_AND_COMPARISON_DOCS_IN_FREE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvmsE`)

**Status & Deliverables**
- **Status:** `Done` (P0, S; commits `55b03ae`, `821a53f`, `6422f92`)
- `docs/pro/enterprise_features.md` showcases `SnowflakeSecurityGuard`, `FilterSecurityGuard`, `VolumePolicyGuard`, OASIS SARIF v2.1.0 & Compliance Bundles, Pro `verity_remediation_ops`, and Multi-Turn Socratic Red-Teaming, with the Free vs Pro matrix and `PRO_FEATURE_REQUIRED` documentation.
- Covered by `tests/unit/test_docs_pro_features_showcase.py`.

### M43: Free MCP Database Guard Pro Gating (`TASK-109-FREE`)

**Task Spec**
- [`M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md`](docs/tasks/M43_TASK_109_FREE_MCP_DATABASE_GUARD_PRO_GATING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvm_M`)

**Status & Deliverables**
- **Status:** `Done` (P0, XS; commits `44f1e84`, `9ea71a1`, `59672b9`, `1b5a7d7`)
- `validate_nosql_filter` and `enforce_volume_policy` in `src/verity/mcp_server/handlers/database_guard.py` return `PRO_FEATURE_REQUIRED` when the `verity-pro` plugin is absent.
- Covered by `tests/unit/mcp_server/test_database_guard_pro_gating.py`.

### M44: Free Read-Only Guard & Router Decoupling (`TASK-106-FREE`)

**Task Spec**
- [`M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md`](docs/tasks/M44_TASK_106_FREE_READONLY_GUARD_AND_ROUTER_DECOUPLING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvmgk`)

**Status & Deliverables**
- **Status:** `Done` (P1, S; commits `bc8dbcb`, `99e3e70`, `daa814f`)
- `readonly_guard.py` blocks `run_sql`, `execute_sql`, `upsert`, `post_`, `put_`, `patch_`, `chmod`, and `kill` in addition to the existing destructive verbs.
- `dual_path_router.py` removes the hardcoded `"formula": "1 + 1"` argument for unknown tools and emits a schema-driven required-argument skeleton with neutral values, or an explicit `NEEDS_ARGS` marker when a required argument cannot be synthesised safely.
- Covered by `tests/unit/test_readonly_guard.py` and `tests/unit/test_dual_path_router.py`.

### M45: Free README Tier 1/2 Focus, Pro Showcase & Parity (`TASK-110-FREE`)

**Task Spec**
- [`M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md`](docs/tasks/M45_TASK_110_FREE_README_TIER1_2_FOCUS_PRO_SHOWCASE_AND_PARITY.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhLvnMQ`)

**Status & Deliverables**
- **Status:** `Done` (P0, S; commits `55b03ae`, `1716237`, `6422f92`)
- `README.md` leads with Tier 1 (12) / Tier 2 (13), a single auxiliary pointer, and the Pro showcase section.
- `[Pro]` badge on `--format sarif` with `PRO_FEATURE_REQUIRED` / exit code `2`; Free formats unbadged.
- Covered by `tests/unit/test_readme_parity.py`.

---

## Next-Gen SAST, UX & Supply-Chain Wave (`M46`–`M55` Done)

### M46: Unified `verity scan` CLI (`mcp-fingerprints` + `mcp-vulnerabilities`, SBOM & Drift) (`TASK-82-FREE`)

**Task Spec**
- [`M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md`](docs/tasks/M46_TASK_82_FREE_UNIFIED_SCAN_CLI_SBOM_AND_DRIFT.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjAI`)

**Status & Deliverables**
- **Status:** `Done` (P2, L; `v0.2.2`; commits `48fe803`, `621f605`, `7176895`, `e4c1124`, `861aeb0`, `61500f9`, `e78aaee`)
- 17-client discovery (`claude_code`, `goose`, `junie`, `vscode`, `antigravity`, `openhands`, `trae`, `lmstudio`, etc.) with lossless JSONC comment/trailing-comma stripping, `--client` filtering, and opt-in `--scan-global`.
- Composable `--scanners` orchestrator, offline BK-Tree `TyposquatDetector` (6,000+ corpus, `--typosquat-threshold`), `ConflictDetector` (`TOOL_COLLISION`), transitive reachability (`--call-analysis`, `--no-call-analysis`, `--reachable-only`, `--manifest`), and `taint`/`ast` deduplication.
- Additive OWASP MCP/LLM Top 10 enrichment & compliance scorecards (`--compliance`, `--fail-on-non-compliant`), CycloneDX 1.6 (`--format cyclonedx`) & SPDX 2.3 (`--format spdx`) SBOM export, inventory drift (`--save-inventory-baseline`, `--compare-inventory-baseline`, `--fail-on-drift` exiting `2`), and `verity_security_scan` MCP parity.
- Released as `v0.2.2` on PyPI & Homebrew tap; verified green (`895 passed, 1 skipped` in `uv run pytest tests/`, `uv run ruff check src tests scripts`, `uv run verity test --demo`, `uv run mkdocs build --strict`).

### M47: Zero-Signup Local Web Control Center & Report Explorer (`verity view`) (`TASK-83-FREE`)

**Task Spec**
- [`M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md`](docs/tasks/M47_TASK_83_FREE_LOCAL_WEB_VIEWER_SPA.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjFQ`)

**Status & Deliverables**
- **Status:** `Done` (P1, L; `v0.2.4`)
- Interactive-by-default loopback HTTP + SSE control center (`--read-only` opt-out, `--allow-live-scan` backward-compatible alias, `--view` on `scan`/`test`), 4-layer localhost security gate (loopback bind, literal `Host` DNS-rebinding block, `Sec-Fetch-Site`/`Origin` check, 256-bit `#token=` -> `X-Verity-View-Token`), and zero-inline strict CSP.
- Concise 1-line backend terminal & SSE `ActivityLogBuffer` (`activity.py`, zero `GET 200` static/health noise, ANSI/control-char + `_scrub_secrets()` sanitization) plus secret-scrubbed `ArtifactIndex` (`verity.scan.v1`, `verity.test.v1`, `verity.sbom.v1`, `verity.stream.jsonl`, offline `.sarif`).
- Zero-build native ES module SPA (`importlib.resources` wheel packaging, `<dialog closedby="any">`, `[popover]`, `light-dark()`, `tbody.moveBefore()`, `textContent`-only XSS immunity) featuring the top Hero Quick-Launch bar, 6 full-feature `verity-redteam-core` control views, `M40` `PRO_FEATURE_REQUIRED` gates on live SARIF export & `/api/v1/explain`, and `ViewerRegistry` plugin hooks.
- Released as `v0.2.4` on PyPI & Homebrew tap (`verity-redteam-core==0.2.4`); portal guide at [`docs/cli/web-viewer.md`](docs/cli/web-viewer.md).

### M48: Interactive Onboarding Wizard (`verity init`) & Safe Config Fix (`verity fix`) (`TASK-84-FREE`)

**Task Spec**
- [`M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md`](docs/tasks/M48_TASK_84_FREE_INTERACTIVE_INIT_AND_SAFE_FIX.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjKw`)

**Status & Deliverables**
- **Status:** `Done` (P1, L; `v0.2.10`)
- Shipped lossless `JsoncPatcher`, `AtomicBackupManager` byte-for-byte handshake rollback, and the `verity init` 5-step wizard (`--all-clients`, `--workspace`, `--non-interactive`, `-y`/`--yes`, `--register-mcp`, `--auto-approve`).
- Shipped `verity fix` dry-run/write remediation (`pin-versions`, `externalize-secrets`, `harden-config`) plus the `PRO_FEATURE_REQUIRED` (exit `2`) Pro AST/GitOps gate; covered by `tests/unit/test_init_and_fix.py`.

### M49: Opt-In `--llm-assist` Semantic Alignment Analyzer on UCP Path B (`TASK-87-FREE`)

**Task Spec**
- [`M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md`](docs/tasks/M49_TASK_87_FREE_OPT_IN_LLM_ASSIST_SEMANTIC_ALIGNMENT.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjOY`)

**Status & Deliverables**
- **Status:** `Done` (P1, M; `v0.2.11`)
- `python_ast.py` `visit_AsyncFunctionDef` and real `CWE-22`/`89`/`862` heuristics shipped in `M39`.
- Wired `DualPathRouter.route_server(...)` into `ConsolidatedSecurityAuditor.audit_server(..., live_probe=True)` for non-empty `live_cap.tools` (UCP Path B classification) and corrected `TEMPLATE_INDICATORS` in `src/verity/scanner/static_rules.py`.
- Shipped pure-stdlib `src/verity/scanner/semantic_assist.py` (`SemanticAssistClient` over `urllib.request`, supporting `ollama`, `deepseek`, `openai`, `anthropic`, and `gemini`) with input pre-sanitization, exact `evidence_span` substring verification, and advisory-only `VERITY-SEMANTIC-ASSIST-ADVISORY` (`provenance: ADVISORY_LLM_ASSIST`, severity `INFO`), plus `--llm-assist`, `--llm-provider`, `--llm-model`, and `--fail-on-advisory` on `verity scan`; covered by `tests/unit/test_auditor_dual_path.py` and `tests/unit/scanner/test_semantic_assist.py`.

### M50: Free `PRO_FEATURE_REQUIRED` Plugin Hooks for `--autofix` and `--explain` (`TASK-88-89-FREE`)

**Task Spec**
- [`M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md`](docs/tasks/M50_TASK_88_89_FREE_AUTOFIX_AND_EXPLAIN_PLUGIN_HOOKS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjTI`)

**Status & Deliverables**
- **Status:** `Done` (P1, S; `v0.2.12`)
- `AutofixProviderProtocol` / `ExplainProviderProtocol` in `src/verity/mcp_server/protocols.py` plus `set_autofix_provider` / `set_explain_provider` hooks on `VerityToolDispatcher`.
- `synthesize_verified_patch` / `explain_finding_context` in `verity_remediation_ops` (`finding` / `snippet` options), delegating to registered providers and failing closed with `PRO_FEATURE_REQUIRED` (exit code `2`) when `verity-pro` is absent.
- `verity scan --explain` and `verity fix --autofix` return `PRO_FEATURE_REQUIRED` (exit code `2`) without `verity-pro`; covered by `tests/unit/mcp_server/test_autofix_and_explain_hooks.py`.

### M51: Bundled Snapshot Sync (`passports`/`vulns`), Sigstore Verification & Config Scanner Dedup (`TASK-94-FREE`)

**Task Spec**
- [`M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md`](docs/tasks/M51_TASK_94_FREE_SNAPSHOT_SYNC_SIGSTORE_AND_DEDUP.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjXY`)

**Status & Deliverables**
- **Status:** `Done` (P1, M; `v0.2.13`)
- Synced `src/verity/data/passports.json.gz` (6,643 MCP server passports) and `src/verity/data/vulnerabilities.json.gz` (934 OSV v1.6.0 advisories) so offline scans start from current data.
- Added `validate_snapshot_payload`, `verify_snapshot_sigstore`, and `_verify_downloaded_snapshot` in `src/verity/data_fetcher.py`, enforcing Sigstore bundle verification (via `mcp_vulnerabilities.attestation.verifier.verify_sigstore_bundle`) and SHA-256 manifest checksum verification on remote snapshot fetches while keeping offline fallback intact.
- Consolidated `StaticConfigScanner` (`src/verity/onboarding/config_scanner.py`) to delegate `is_secret_env_entry`, `_parse_file_data`, and `_extract_server_specs` to `MultiClientConfigScanner` (`src/verity/discovery/config_scanner.py`).
- Covered by `tests/unit/test_snapshot_sigstore_and_dedup.py`.

### M52: Multi-Framework Agent SAST (LangChain/CrewAI/AutoGen) & Optional YARA Engine (`TASK-95-FREE`)

**Task Spec**
- [`M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md`](docs/tasks/M52_TASK_95_FREE_MULTI_FRAMEWORK_AGENT_SAST_AND_YARA.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjcE`)

**Status & Deliverables**
- **Status:** `Done` (P1, L; `v0.2.14`)
- Shipped shared AST helpers in `src/verity/scanner/agent_common.py` (`AgentSourceVisitor`, `detect_sink`, `module_imports`, `call_dotted_name`) and multi-framework visitors in `src/verity/scanner/langchain_ast.py` (`LangChainAstVisitor`, `scan_langchain_source`, `scan_langchain_file`), `src/verity/scanner/crewai_ast.py` (`CrewAiAstVisitor`, `scan_crewai_source`, `scan_crewai_file`, `VERITY-AST-CREWAI-CODE-EXEC`), and `src/verity/scanner/autogen_ast.py` (`AutoGenAstVisitor`, `scan_autogen_source`, `scan_autogen_file`, `VERITY-AST-AUTOGEN-NO-DOCKER`).
- Shipped the optional `src/verity/scanner/yara_engine.py` (`YaraSignatureEngine`, `YaraScanStatus`, `is_yara_available`, `VERITY-YARA-<rule>`) with graceful fallback when `yara-python` is absent, integrated via `McpAstScannerEngine` (`_scan_python_with_frameworks`, `yara_rules_dir`) and covered by `tests/unit/scanner/test_multi_framework_and_yara.py`.

### M53: Pre-Boot Maintainer & Package Reputation Scoring (0-100) (`TASK-97-FREE`)

**Task Spec**
- [`M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md`](docs/tasks/M53_TASK_97_FREE_PRE_BOOT_REPUTATION_SCORING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMEjic`)

**Status & Deliverables**
- **Status:** `Done` (P2, S; `v0.2.15`)
- Shipped deterministic 0–100 `ReputationScorer` (`src/verity/scanner/reputation.py`) with `REPUTATION-LOW-SCORE` / `REPUTATION-TYPOSQUAT-SUSPECT` flags.
- Wired opt-in Path B scoring into `DualPathRouter` (`src/verity/scanner/dual_path_router.py`) and `ConsolidatedSecurityAuditor` (`src/verity/discovery/auditor.py`), with `--min-reputation-score 0-100` on `verity scan` (`src/verity/cli.py`).
- `VERITY_OFFLINE=1` / `--offline` returns a neutral `50` fallback (`offline_fallback=True`) with zero network I/O.
- Covered by `tests/unit/test_reputation.py` and `tests/unit/test_dual_path_router.py`.

### M54: GitHub Pipeline Publishing, Homebrew Tap, GitHub Releases & Upstream Sync Automation (`TASK-111-FREE`)

**Task Spec**
- [`M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md`](docs/tasks/M54_TASK_111_FREE_PIPELINE_PUBLISHING_AND_RELEASE_AUTOMATION.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMX-Sc`)

**Status & Deliverables**
- **Status:** `Done` (P0, M)
- Fix `homebrew-tap.yml` `workflow_dispatch`/main fallback version resolution, pass `--from-lock`, run `ruby -c` syntax validation, and add an explicit `HOMEBREW_TAP_TOKEN` secret preflight check.
- Expand `workflow.yaml` on `v*` tags to publish a GitHub Release with built wheel, sdist, and `SHA256SUMS.txt`, and trigger post-publish `INSTALL_SOURCE=pypi` container verification.
- Add `.github/workflows/upstream-sync.yml` (`repository_dispatch`, weekly cron, `workflow_dispatch`) to update `mcp-fingerprints`/`mcp-vulnerabilities` in `uv.lock`, refresh `src/verity/data/*.json.gz`, run gates, and open/update a PR.

### M55: CI Workflow Hygiene, Dynamic E2E Container Version Parity & Static Security Gates (`TASK-112-FREE`)

**Task Spec**
- [`M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md`](docs/tasks/M55_TASK_112_FREE_CI_TEST_HYGIENE_AND_VERSION_PARITY.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhMX-Wo`)

**Status & Deliverables**
- **Status:** `Done` (P0, S)
- Dynamically discover all `.github/workflows/*.{yml,yaml}` files (including `pages.yml` and `upstream-sync.yml`) in `tests/unit/test_workflow_hygiene.py`.
- Replace hardcoded `"0.2.2"` literals across `tests/e2e_containers/` Dockerfiles, `verify_all_scenarios.sh`, `run_e2e.sh`, and `test_cli_auditor_parity.py` with dynamic `VERITY_VERSION` resolution from `pyproject.toml` / `verity.__version__`.
- Include `scripts` in `ruff check src tests scripts` across `ci.yml` / `full-tests.yml` and run `scripts/build_docs_portal.py --check` on PRs in `ci.yml`.

### M56: Free SARIF v2.1.0 Export in `verity-redteam-core` (`TASK-113-FREE`)

**Task Spec**
- [`M56_TASK_113_FREE_SARIF_V210_CORE.md`](docs/tasks/M56_TASK_113_FREE_SARIF_V210_CORE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMCxo`)

**Status & Deliverables**
- **Status:** `Done` (P0, S) — `_stdlib_sarif_exporter()` and `_load_sarif_exporter()` fallback already exist in `src/verity/cli.py:96,185-206`. — shipped in `v0.8.0` (`691cf89`)
- **Remaining gaps:** Remove SARIF Pro gates in `src/verity/cli.py:1206` (`--format sarif`), `src/verity/cli.py:2624` (`drift_sarif`), `src/verity/viewer/actions.py:724` (`PRO_FEATURE_REQUIRED`), and `src/verity/viewer/static/views/findings.js:440` (`"SARIF v2.1.0 [Pro]"`).
- Unblock single-repo OASIS SARIF v2.1.0 export (`verity scan --format sarif`, `verity test --format sarif`, `verity view`, `action.yml`) in the Apache-2.0 core with zero Pro gate; reserve Pro (`verity-lite`) for fleet governance, `partialFingerprints`/`suppressions[]`, and signed audit bundles.
- Preserve `artifactLocation.uri`, `region.startLine` (fallback `1`), and `driver.version == verity.__version__`.

### M57: Default ANSI/Unicode Sanitization & Nonce-Framed Untrusted Evidence (`TASK-114-FREE`)

**Task Spec**
- [`M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md`](docs/tasks/M57_TASK_114_FREE_ANSI_UNICODE_SANITIZATION_AND_NONCE_FRAMING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMC6k`)

**Status & Deliverables**
- **Status:** `Done` (P0, M — shipped in `v0.6.0`, commits `699d799`, `db3952b`)
- Enable 4-layer prompt-injection sanitization by default across all CLI and MCP outputs (`[ANSI:...]`, `\uXXXX` escaping of C0/C1/BiDi/tag/zero-width chars, `max_chars=240`, `evidence.escaped_snippet`, and randomized `<untrusted_evidence nonce="...">` Markdown tags).
- Reserve `--visualize-ansi-codes` strictly for human TTY highlighting and keep `stdout` pure data in `--format json` / `--format sarif`.

### M58: LLM-Safe JSON Envelope, Structured Error Codes & Compliance Control Matrix (`TASK-115-FREE`)

**Task Spec**
- [`M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md`](docs/tasks/M58_TASK_115_FREE_LLM_SAFE_JSON_ENVELOPE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDCM`)

**Status & Deliverables**
- **Status:** `Done` (P0, S — shipped in `v0.7.0`, commit `75b9ba7`; 1,489 passed/1 skipped Free tests, 0 ruff errors, 4/4 demo, 21/21 Pro regression)
- Emit top-level `schema_version: "1.0"`, `status`, `exit_code`, and `command_succeeded: true` on both exit `0` and `1` (`false` only on exit `2`) in `--format json` (`verity test` wraps probe results under `"results": [...]`).
- Standardize 6 `ERR_*` codes (`ERR_MISSING_CREDENTIALS`, `ERR_MODEL_NOT_FOUND`, `ERR_RATE_LIMITED`, `ERR_MCP_SERVER_TIMEOUT`, `ERR_MCP_SCHEMA_DRIFT`, `ERR_CONFIG_PARSE`) with `next_action` hints on exit `2` (`stdout`/`--output`; human diagnostics on `stderr`).
- Upgrade `--compliance` with `control_matrix` (`tested_passed`, `tested_failed`, `not_applicable_static`, scoped by `--compliance` standard) in `src/verity/reporting/sbom.py` (preserving existing `compliance.categories`, rather than `auditor.py`) and render `### Control Coverage Matrix` in `src/verity/reporting/markdown.py`.

### M59: Collapse Default `verity serve` MCP Surface to 3 Core Tools & Omit Unlicensed Pro Actions (`TASK-116-FREE`)

**Task Spec**
- [`M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md`](docs/tasks/M59_TASK_116_FREE_COLLAPSE_MCP_SURFACE_AND_OMIT_PRO.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDLg`)

**Status & Deliverables**
- **Status:** `Done` (P0, M) — shipped in `v0.8.0` (`691cf89`)
- Collapse default `tools/list` to `verity_scan`, `verity_policy_check`, and `verity_remediate_preview` (plus `audit_workspace_security` / `audit_mcp_configs` prompts), gating legacy and DB tools behind `--legacy-tools` / `--profile db`.
- Omit unlicensed Pro tools/actions from `tools/list` (returning `retryable: false`, `UNAVAILABLE_IN_COMMUNITY_EDITION`, and `free_alternative` on direct call), default to `stdio`, and harden opt-in HTTP/SSE.

### M60: JSONC-Safe `verity mcp install`, `AtomicBackupManager` & Durable Command Resolution (`TASK-117-FREE`)

**Task Spec**
- [`M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md`](docs/tasks/M60_TASK_117_FREE_JSONC_MCP_INSTALL_AND_DURABLE_CMD.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDUc`)

**Status & Deliverables**
- **Status:** `Done` (P0, M) — `AtomicBackupManager` (`src/verity/onboarding/backup.py:24`), `JsoncPatcher` (`src/verity/onboarding/jsonc_patcher.py:27`), `ClaudeDesktopPatcher`, `VsCodeCopilotPatcher`, and `verity fix --rollback` (`src/verity/cli.py:3170`) already exist. — shipped in `v0.8.0` (`691cf89`)
- **Remaining gaps:** Add `verity mcp install` / `verity mcp rollback` CLI subcommands, `tokenize_jsonc` / `set_top_level_jsonc_key`, and `resolve_durable_mcp_command`.
- Unify MCP onboarding into `verity mcp install [--client ... --scope project|user]` and `verity mcp rollback` using `tokenize_jsonc` / `set_top_level_jsonc_key`, `AtomicBackupManager` SHA-256 manifests (`os.fsync` + `os.replace`), and `resolve_durable_mcp_command`.
- Default `verity fix` to `--dry-run` (requiring `--apply` / `--write`) with client-aware `pin-versions` and `externalize-secrets` (`${env:VAR}`, `.gitignore` check).

### M61: Zero-Init `verity scan .` (Project-Scoped Default) & Dev Loopback Noise Tuning (`TASK-118-FREE`)

**Task Spec**
- [`M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md`](docs/tasks/M61_TASK_118_FREE_ZERO_INIT_SCAN_AND_DEV_NOISE_TUNING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDbs`)

**Status & Deliverables**
- **Status:** `Done` (P0, S) — shipped in `v0.8.0` (`691cf89`)
- Run `verity scan .` and `verity mcp install` cleanly with zero prior `verity init` files (suggesting `.verity/` in `.gitignore`), scoping `MultiClientConfigScanner` to project scope by default (`--global` / `--all-clients` opt-in with `stale_config` downgrade).
- Tune localhost/loopback dev MCP findings to `info`/`low` while keeping `0.0.0.0`, wildcard mounts, unguarded shells, secrets, hidden Unicode/ANSI, and `mcp-lock.json` drift at `high`/`critical`.

### M62: Injection-Safe `SKILL.md` & Non-TTY Safe `verity init` (`TASK-119-FREE`)

**Task Spec**
- [`M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md`](docs/tasks/M62_TASK_119_FREE_INIT_SKILL_MD_AND_NON_TTY.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDk4`)

**Status & Deliverables**
- **Status:** `Done` (P1, S) — shipped in `v0.8.0` (`691cf89`)
- Auto-detect `!sys.stdin.isatty()` and support `--yes` without blocking on `stdin`, scaffolding `verity.toml`, `.verityignore`, `.agents/policies.yaml`, and injection-safe `.agents/skills/verity-security/SKILL.md` (`--no-skill` opt-out).
- Leave `AGENTS.md` and `CLAUDE.md` untouched unless `--update-agents-md` is explicitly passed.
- **Gap Note:** `--non-interactive` and `--yes` are already wired in `src/verity/cli.py`, while `wizard.py` `isatty` detection and `.agents/skills/verity-security/SKILL.md` generation remain open.

### M63: `verity doctor [--format json] [--smoke]` Health & Spawnability Diagnostics (`TASK-120-FREE`)

**Task Spec**
- [`M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md`](docs/tasks/M63_TASK_120_FREE_DOCTOR_DIAGNOSTICS_AND_SMOKE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMDt4`)

**Status & Deliverables**
- **Status:** `Done` (P1, M) — shipped in `v0.8.0` (`691cf89`)
- Add `verity doctor [--format text|json] [--smoke] [--check-keychain]` validating configs, `SKILL.md`, GUI-env durable MCP spawnability, Ollama `/api/tags` (`250 ms`), non-secret auth refs, and cached probes (`.verity/probe_cache.json`, `<300 ms`).
- Avoid Keychain prompts and paid LLM calls unless `--check-keychain` or `--smoke` (isolated `TemporaryDirectory`) is explicitly requested.

### M64: Hardened `--live` MCP Sandboxing & `.verity/mcp-lock.json` Supply-Chain Pinning (`TASK-121-FREE`)

**Task Spec**
- [`M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md`](docs/tasks/M64_TASK_121_FREE_HARDENED_LIVE_SANDBOX_AND_MCP_LOCK.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMD30`)

**Status & Deliverables**
- **Status:** `Done` (P1, L) — shipped in `v0.8.0` (`691cf89`)
- Harden `StdioDiscoveryTransport` with pre-spawn shell denylist (`--allow-untrusted-exec`), stripped env allowlist + isolated `TMPDIR`/`HOME`, `1 MiB` line cap, `10s` timeout, `os.killpg` teardown, and `sandbox-exec`/`bwrap` (`--require-os-sandbox`).
- Add `verity lock [--verify-only]` and `.verity/mcp-lock.json` pinning canonical hashes to distinguish `mcp-version-upgrade` (`info`/`low`) from `mcp-schema-drift` (`critical`/`high`, exit `1`).

### M65: Production `httpx` Client & Multi-Span Grounding for `verity scan --llm-assist` (`TASK-122-FREE`)

**Task Spec**
- [`M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md`](docs/tasks/M65_TASK_122_FREE_HTTPX_CLIENT_AND_MULTISPAN_GROUNDING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMEAw`)

**Status & Deliverables**
- **Status:** `Done` (P1, M) — shipped in `v0.8.0` (`691cf89`)
- Upgrade `SemanticAssistClient` to `httpx` (BSD-3-Clause) with base URL overrides, `trust_env=True`, custom CAs (`SSL_CERT_FILE`), granular timeouts, bounded `Retry-After` retries, and provider SSE/schema normalization.
- Upgrade grounding to `GroundedFinding` (`spans: list[CodeSpan]`) + `verify_multi_span_grounding` with bounded retry (`max_retries = 2`).

### M66: Local CLI Discovery (`verity discover`) & Unified `ExecutionBackend` + ACP (`TASK-123-FREE`)

**Task Spec**
- [`M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md`](docs/tasks/M66_TASK_123_FREE_DISCOVER_AND_UNIFIED_EXECUTION_BACKEND_ACP.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOMELc`)

**Status & Deliverables**
- **Status:** `Done` (P2, L) — shipped in `v0.8.0` (`691cf89`)
- Add `verity discover [--format text|json]` with concurrent `PATH`/fallback-bin probing, `TargetStatus` state machine, and `.verity/probe_cache.json`.
- Ship unified `ExecutionBackend` (`AcpExecutionBackend` over `agent-client-protocol` + `HeadlessCliBackend` with `stdin=DEVNULL`, `pty.openpty()` fallback, two-tier watchdog, and `os.killpg` teardown).

### M67: Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation) (`TASK-124-FREE`)

**Task Spec**
- [`M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md`](docs/tasks/M67_TASK_124_FREE_STRUCTURED_PROVENANCE_METADATA.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOlHDs`)

**Status & Deliverables**
- **Status:** `Done` (P1, M; `v0.2.16`)
- Canonical `MCPFingerprintRecord` Draft 2020-12 schema + `PassportSchemaValidator` checks for `upstream.repo_url`, normalized `upstream.purl` (`pypi`/`npm`/`github`), 40-char lowercase `commit_sha`, and Sigstore Rekor fields (`rekor_log_index`, `rekor_log_id`, `integrated_time`, `certificate_san`, `certificate_issuer`, `bundle_sha256`).
- Strict OSV `aliases` (identical) vs `related` (adjacent) hygiene in `data_fetcher.py`, canonical Git trailers (`Upstream-Repo`, `Upstream-Commit`, `Package-PURL`, `Rekor-Log-Index`), and `.github/workflows/validate-provenance.yml` rejecting raw `@username` mentions.

### M68: Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding) (`TASK-125-FREE`)

**Task Spec**
- [`M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md`](docs/tasks/M68_TASK_125_FREE_CURATED_LISTS_AND_PUBLIC_OSV_FEEDS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOlHFU`)

**Status & Deliverables**
- **Status:** `Done` (P1, M; `v0.2.16`)
- Per-record OSV v1.6.0 export (`MCPVULN-YYYY-NNNN.json` with `schema_version: "1.6.0"`, `aliases`, `related`, `affected[].package.purl`, `ranges[]`, typed `references[]`) and deterministic `scripts/package_osv_feed.py` producing `osv-records.zip` + `SHA256SUMS` (with checksum-verified offline loading in `data_fetcher.py`).
- Single-PR curated ecosystem onboarding guide & template (`docs/ecosystem/curated_lists.md`) for `awesome-mcp-servers` and MCP directories with anti-spam cadence guardrails.

### M69: Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`) (`TASK-126-FREE`)

**Task Spec**
- [`M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md`](docs/tasks/M69_TASK_126_FREE_CROSS_REPO_THREAD_LINKING_GUARDRAIL.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhOlHGo`)

**Status & Deliverables**
- **Status:** `Done` (P2, S; `v0.2.16`)
- `.github/PULL_REQUEST_TEMPLATE.md` section `## Upstream Thread Cross-References (Optional)` enforcing neutral `owner/repo#123` phrasing only when 1-to-1 relevant (banning cross-repo `Fixes`/`Closes`/`Resolves` and bulk drive-by linking).
- Pure-stdlib `scripts/check_cross_refs.py` + `.github/workflows/check-cross-refs.yml` enforcing per-PR link cap (max `2`), closing-keyword ban, `@username` hygiene, and mockable GitHub REST existence/lock checks.

### M70: Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening (`TASK-127-FREE`)

**Task Spec**
- [`M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md`](docs/tasks/M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPOKnY`)

**Status & Deliverables**
- **Status:** `Done` (P1, S; `v0.2.18`)
- Replaced `importlib.resources` snapshot extraction in `.github/workflows/upstream-sync.yml` (`cec1155`) with verified GitHub Release asset downloads (`passports.json.gz`, `vulnerabilities.json.gz`, `SHA256SUMS.txt`, `RELEASE_DELTA.md`) gated by `scripts/format_upstream_delta.py verify` and verbatim `RELEASE_DELTA.md` chaining (`format`, 50k cap, mention hygiene, git trailers).
- Cross-repo concurrency & self-trigger hardening in `mcp-vulnerabilities` (`5b52b87` — distinct concurrency groups `mcp-vuln-data-sync` / `mcp-vuln-cross-repo-sync` and `!src/mcp_vulnerabilities/__init__.py` trigger exclusion) and `mcp-fingerprints` (`70c0e4be`, `c417881f`), plus `v0.2.18` sync to `mcp-vulnerabilities==1.7.74` and `mcp-fingerprints==1.4.32`.

### M71: Targeted Upstream Disclosure & Embargo Guard (`TASK-128-FREE`)

**Task Spec**
- [`M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md`](docs/tasks/M71_TASK_128_FREE_TARGETED_DISCLOSURE_EMBARGO_GUARD.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPiHls`)

**Status & Deliverables**
- **Status:** `Done` (P1, M) — shipped in `v0.8.0` (`691cf89`)
- Define coordinated vulnerability disclosure policy and embargo rules in `SECURITY.md`, add `docs/ecosystem/disclosure_templates.md` and `.github/ISSUE_TEMPLATE/` templates.
- Implement pure-stdlib `scripts/check_embargo.py` (disclosure state machine `not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`, `human_reviewed_by` gate, PVR/`SECURITY.md` preflight), `.github/workflows/embargo-guard.yml`, and `tests/unit/test_embargo_guard.py`.

### M72: Dedicated Mention Linter, Comment Scanning & Maintainer Bypass (`TASK-129-FREE`)

**Task Spec**
- [`M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md`](docs/tasks/M72_TASK_129_FREE_DEDICATED_MENTION_LINTER_COMMENT_SCANNING.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPiHqs`)

**Status & Deliverables**
- **Status:** `Done` (P1, S) — shipped in `v0.8.0` (`691cf89`)
- Add `.github/workflows/lint-mentions.yml` covering `issue_comment`, `pull_request_review_comment`, `pull_request`, `fingerprints/**/*.json` & `vulnerabilities/**/*.json` payloads, and `approved-upstream-ping` maintainer label bypass.
- Implement dedicated mention linter (`scripts/lint_mentions.py` or extending `scripts/check_git_trailers.py`) and `tests/unit/test_mention_linter.py`.

### M73: External Curated List & OSV.dev Feed Submissions (`TASK-130-FREE`)

**Task Spec**
- [`M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md`](docs/tasks/M73_TASK_130_FREE_EXTERNAL_CURATED_LIST_AND_OSV_SUBMISSIONS.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPiHwM`)

**Status & Deliverables**
- **Status:** `Done` (P2, XS) — Verified `2026-12-29`: `mcp-vulnerabilities` `v1.8.40` assets recorded, `google/osv.dev` `#6111`/`#6213`/`#6269` `NOT_PLANNED` policy & `GHSA`/`ossf/osv-schema#568` pivot documented, `punkpeye` Glama gate & `wong2` `mcpservers.org/submit` redirect documented for manual owner submission.
- **Verified closeout (`2026-12-29`):** `google/osv.dev` policy blocker (`#6111`/`#6213`/`#6269` `NOT_PLANNED`) → `GHSA` pivot + `ossf/osv-schema#568`; `punkpeye` Glama gate & `wong2` `mcpservers.org/submit` redirect documented for manual owner submission in `docs/ecosystem/curated_lists.md`.

### M74: Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs (`TASK-131-FREE`)

**Task Spec**
- [`M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md`](docs/tasks/M74_TASK_131_FREE_ELIMINATE_SYNC_PR_STARTUP_FAILURE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPiH1s`)

**Status & Deliverables**
- **Status:** `Done` (P1, S — commits `a52d53a`, `1ba3688`, `c0f2a60`, `6f362a3`)
- Switch `.github/workflows/check-cross-refs.yml` from `pull_request_target` to `pull_request` with `concurrency:`, and fix `.github/workflows/upstream-sync.yml` 4s merge-before-check-starts race.
- Update `tests/unit/test_cross_repo_thread_linking.py` and align with `verityredteam` `TASK-125-PRO`.

### M75: OSV.dev & Downstream Consumer Verification (`TASK-132-FREE`)

**Task Spec**
- [`M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md`](docs/tasks/M75_TASK_132_FREE_OSV_CONSUMER_VERIFICATION.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhPiH6U`)

**Status & Deliverables**
- **Status:** `Done` (P1, S) — shipped in `v0.8.0` (`691cf89`)
- Verify end-to-end ingestion of `mcp-vulnerabilities-osv.zip` / `osv-records.zip` via `osv-scanner` offline/feed mode in CI / `.github/workflows/e2e-containers.yml` and `tests/unit/test_osv_consumer_parity.py`.

### M76: 15-Client MCP Config Parity & Zed Command Unwrapping (`TASK-133-FREE`)

**Task Spec**
- [`M76_15_client_mcp_config_parity.md`](docs/tasks/M76_15_client_mcp_config_parity.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhQpz-s`)

**Status & Deliverables**
- **Status:** `Done` (P0, S)
- Unwrap nested `command` dicts for Zed (`path`/`args`/`env`) and VS Code/Copilot (`command`/`args`/`env`) in `src/verity/discovery/config_scanner.py` so `DiscoveredServerConfig.command` is always a `str`.
- Add Linux Claude Desktop (`~/.config/claude-desktop/config.json`), Windows Zed (`%LOCALAPPDATA%\Zed\settings.json`), and Windows Goose (`%LOCALAPPDATA%\goose\config.yaml`) paths, include `<cwd>/.cursor/mcp.json` under `ClientType.CURSOR` (deduplicated with `WORKSPACE`), and verify via `tests/unit/test_config_scanner_parity.py`.

### M77: SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard (`TASK-134-FREE`)

**Task Spec**
- [`M77_sql_guard_order_by_hardening.md`](docs/tasks/M77_sql_guard_order_by_hardening.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhTclzc`)

**Status & Deliverables**
- **Status:** `Done` (P0, S)
- Block `exp.Subquery`, `exp.Select`, `exp.Case`, `exp.If`, and `DISALLOWED_ORDER_BY_FUNCTIONS` (`SLEEP`, `PG_SLEEP`, `BENCHMARK`) inside `exp.Order` clauses across all 7 SQL dialects (`rule_id="DISALLOW_ORDER_BY_SUBQUERY"`) in `src/verity/mcp_library/sql_guard.py`.
- Merged on `main` at `99ae9b6`; verified with `141` ATDD tests in `tests/unit/test_sql_guard_order_by.py`, `1387 passed, 1 skipped` full Free suite, `74 passed` Pro regression, and clean `ruff check`.

### M78: Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.4` Release (`TASK-135-FREE`)

**Task Spec**
- [`M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md`](docs/tasks/M78_TASK_135_FREE_FIX_ACTION_SARIF_WIRING_AND_V083_RELEASE.md) (GitHub Project #5 Item: `PVTI_lAHOD-xmQM4Br351zhVkt3Q`)

**Status & Deliverables**
- **Status:** `Done` (P0, S) — `verityredteam-free` `v0.8.4` (`cd39b1a`) shipped on PyPI (`52145659424`), GitHub Release (8 assets), Docker (`52144695139`), e2e-containers (`52144695122`), Pages (`52144690801`/`52144748786`), CI (`52145656700`), `Test Verity Action` (`52145656625`), Homebrew Tap (`52148378009`, PR #23 merged), and `verity-scan-action` `v1.0.37` (`52144739105`, 7/7 E2E green, floating `v1` at `56f107ea`, `rev: v0.8.4`). (`v0.8.3` `5daf9a5` was already tagged and published on PyPI.)
- Fix failing `JMartynov/verity-scan-action` run `52125895192` (`Verify E2E Action Workflows / sarif-validation` -> `Check sarif output wiring` in `.github/workflows/test_action.yml:120`), which still asserts `sarif-generated == "false"` while Free `action.yml` now emits single-repo OASIS SARIF v2.1.0 (`sarif-generated=true`).
- Bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `verityredteam-free/action.yml:425` (auto-synced source of truth) to resolve the Node.js 20 / CodeQL Action v3 deprecation warning, complete a full docs/action parity sweep, and ship `verityredteam-free` `v0.8.4` (also including the 2 commits already on `main` ahead of `v0.8.3`: `903544e` and `0b1a2ac`) to unblock the `verity-scan-action` sync release.
