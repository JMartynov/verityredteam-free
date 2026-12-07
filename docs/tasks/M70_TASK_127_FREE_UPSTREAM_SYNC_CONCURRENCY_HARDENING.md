---
task_id: M70
alias: TASK-127-FREE
title: "Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening"
status: Done
priority: Medium (P1)
size: S
estimate_days: 2
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPOKnY
target_repos: [verityredteam-free, mcp-fingerprints, mcp-vulnerabilities]
free_pro_boundary: "Free: SHA256SUMS-verified upstream snapshot downloads, verbatim `RELEASE_DELTA.md` chaining with mention hygiene, and cross-repo CI concurrency/self-trigger isolation. Pro: multi-org enterprise feed mirroring, SLA monitoring, and centralized advisory governance dashboards."
source_research:
  - docs/reports/native_upstream_attribution_report.md
acceptance_tiers: [unit, ruff]
---

# M70 (`TASK-127-FREE`): Upstream Sync Delta Chaining & Cross-Repo Concurrency Hardening

## Status Note (`Done`, `v0.2.18`)

- Shipped in `v0.2.18` (`verity-redteam-core==0.2.18`) with `mcp-vulnerabilities` synced to `1.7.74` and `mcp-fingerprints` synced to `1.4.32`.
- Replaced `importlib.resources` extraction in `.github/workflows/upstream-sync.yml` (`cec1155`) with verified GitHub Release asset downloads (`passports.json.gz`, `vulnerabilities.json.gz`, `SHA256SUMS.txt`, and `RELEASE_DELTA.md`) gated by `scripts/format_upstream_delta.py verify` before copying into `src/verity/data/`.
- Added pure-stdlib `scripts/format_upstream_delta.py` (`format`) to render upstream sync commit messages and PR bodies with verbatim `RELEASE_DELTA.md` chaining, mention hygiene, git trailers (`Upstream-Repo`, `Package-PURL`), and a 50,000-character cap, covered by `tests/unit/test_upstream_delta_formatter.py` and `tests/unit/test_workflow_hygiene.py`.
- Hardened upstream sync pipelines across `mcp-vulnerabilities` (`6466b74`, `fa6a43a`, `5b52b87` — distinct concurrency groups `mcp-vuln-data-sync` in `daily_sync.yml` vs `mcp-vuln-cross-repo-sync` in `cross_repo_sync.yml`, `!src/mcp_vulnerabilities/__init__.py` self-trigger exclusion, `scripts/format_sync_delta.py`, and `src/mcp_vulnerabilities/provenance.py`) and `mcp-fingerprints` (`70c0e4be`, `c417881f` — redundant daily-sync job cleanup and `scripts/format_sync_delta.py`).

## 1. Purpose & Architectural Decisions

- **Problem**: extracting snapshots via `importlib.resources` from `uv.lock` wheels bypassed upstream release checksum verification (`SHA256SUMS.txt`) and omitted upstream `RELEASE_DELTA.md` context from automated sync PRs; meanwhile, shared concurrency groups and missing `__init__.py` path exclusions in `mcp-vulnerabilities` risked cross-workflow cancellation and self-trigger loops.
- **Decision**: download release artifacts directly via `gh release download` for the locked `uv.lock` versions, verify `SHA256SUMS.txt` before mutating `src/verity/data/`, embed verbatim `RELEASE_DELTA.md` sections via `scripts/format_upstream_delta.py` with mention hygiene and trailer preservation, and isolate `daily_sync.yml` vs `cross_repo_sync.yml` concurrency groups in `mcp-vulnerabilities` (`5b52b87`).
- **Deterministic truth invariant**: checksum verification (`verify`) and delta formatting (`format`) are pure-stdlib, offline-testable, and deterministic; `scripts/check_git_trailers.py` validates every generated commit message and PR body before commit/PR creation.
- **Free/Pro boundary**: Free owns open-core upstream snapshot verification, delta formatting, and workflow concurrency hygiene. Pro owns enterprise feed mirroring, custom SLA alerting, and multi-tenant compliance dashboards.

## 2. Target Files

| File | Deliverable |
| :--- | :--- |
| `.github/workflows/upstream-sync.yml` | Downloads `passports.json.gz`, `vulnerabilities.json.gz`, `SHA256SUMS.txt`, and `RELEASE_DELTA.md` for locked `uv.lock` versions; verifies SHA-256 checksums before copying snapshots and renders commit/PR bodies via `scripts/format_upstream_delta.py`. |
| `scripts/format_upstream_delta.py` | Pure-stdlib `verify` and `format` CLI verifying `SHA256SUMS.txt` digests, embedding verbatim upstream `RELEASE_DELTA.md` sections, sanitizing unquoted `@username` mentions, and preserving `Upstream-Repo`/`Package-PURL` trailers within the character budget. |
| `tests/unit/test_upstream_delta_formatter.py` | Unit tests covering SHA-256 verification, tamper/missing rejection, verbatim delta chaining, mention hygiene, deduplication, and 50k cap truncation. |
| `tests/unit/test_workflow_hygiene.py` | Workflow contract tests verifying `upstream-sync.yml` downloads, verifies checksums prior to copy, checks git trailers, and avoids `importlib.resources`. |
| `docs/tasks/M70_TASK_127_FREE_UPSTREAM_SYNC_CONCURRENCY_HARDENING.md` | Task specification and ATDD traceability matrix for `M70` / `TASK-127-FREE`. |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-70.1` | `scripts/format_upstream_delta.py verify` validates snapshot SHA-256 digests against `SHA256SUMS.txt` before `.github/workflows/upstream-sync.yml` copies them into `src/verity/data/`. | Negative controls: tampered artifact bytes and missing `SHA256SUMS.txt` entries fail verification. | `unit` | `tests/unit/test_upstream_delta_formatter.py::test_parse_and_verify_sha256_ignores_siblings`, `tests/unit/test_upstream_delta_formatter.py::test_verify_sha256_rejects_tampered_artifact`, `tests/unit/test_workflow_hygiene.py::test_upstream_sync_downloads_and_verifies_snapshots` |
| `AC-70.2` | `scripts/format_upstream_delta.py format` embeds verbatim upstream `RELEASE_DELTA.md` deltas, deduplicates identical feeds, enforces mention hygiene, and preserves trailers under the size cap. | Benign & negative controls: missing `RELEASE_DELTA.md` degrades cleanly; oversized payloads truncate body text while preserving `Upstream-Repo` and `Package-PURL` trailers. | `unit` | `tests/unit/test_upstream_delta_formatter.py::test_verbatim_delta_embedded_with_mention_hygiene`, `tests/unit/test_upstream_delta_formatter.py::test_character_cap_preserves_trailers_and_hygiene`, `tests/unit/test_upstream_delta_formatter.py::test_cli_format_end_to_end` |
| `AC-70.3` | Documentation portal, `TASK_BOARD.md`, version parity (`0.2.18`), and `mcp-vulnerabilities` concurrency isolation (`5b52b87`) stay in sync. | Clean workspace passes strict MkDocs build, docs portal check, and documentation parity tests. | `unit` / `ruff` | `tests/unit/test_documentation_parity.py`, `uv run python scripts/build_docs_portal.py --check`, `uv run mkdocs build --strict` |
| `AC-70.4` | Lint and the full unit suite pass. | Clean workspace yields zero lint errors and green `verity test --demo`. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_upstream_delta_formatter.py tests/unit/test_workflow_hygiene.py tests/unit/test_documentation_parity.py
uv run pytest tests/
uv run ruff check src tests scripts
uv run python scripts/build_docs_portal.py --check
uv run mkdocs build --strict
uv run verity test --demo
```

## 5. Execution Checklist

- [x] `AC-70.1` verified green (`SHA256SUMS.txt` verification before snapshot copy)
- [x] `AC-70.2` verified green (verbatim `RELEASE_DELTA.md` chaining, hygiene & trailer preservation)
- [x] `AC-70.3` verified green (`v0.2.18` bump, docs portal & `TASK_BOARD.md` parity, `mcp-vulnerabilities` `5b52b87`)
- [x] `AC-70.4` verified green (`ruff` + full `pytest` + `mkdocs build --strict` + `verity test --demo`)
- [x] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPOKnY` synced & status updated
