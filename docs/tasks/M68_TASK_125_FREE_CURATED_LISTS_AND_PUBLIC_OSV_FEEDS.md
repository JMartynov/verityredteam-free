---
task_id: M68
alias: TASK-125-FREE
title: "Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding)"
status: Done
priority: Medium (P1)
size: M
estimate_days: 3
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhOlHFU
target_repos: [verityredteam-free, mcp-vulnerabilities]
free_pro_boundary: "Free: deterministic OSV v1.6.0 per-record export, release packaging (`osv-records.zip` + `SHA256SUMS`, optional Sigstore `cosign`/GitHub OIDC attestation), checksum-verified consumer loading, and restrained curated-list onboarding templates. Pro: automated ecosystem-wide ingest orchestration, cross-feed drift dashboards, and signed global posture reports."
source_research:
  - docs/reports/native_upstream_attribution_report.md
acceptance_tiers: [unit, ruff]
---

# M68 (`TASK-125-FREE`): Curated Lists & Public OSV v1.6.0 Feeds (Release Packaging & Ecosystem Onboarding)

## Status Note (`Done`, `v0.2.16`)

- Shipped in `v0.2.16` (`verity-redteam-core==0.2.16`).
- Added deterministic OSV v1.6.0 per-record exporter and release packager in `scripts/package_osv_feed.py` producing `osv-records.zip`, `mcp-vulnerabilities-osv.zip`, and `SHA256SUMS` (with `validate_curated_list_submission` anti-spam checks).
- Added `verify_sha256sums` and `load_osv_archive_offline` in `src/verity/data_fetcher.py` plus `VulnerabilityIndex.load_from_osv_archive` in `src/verity/lookup/index.py` for checksum-verified offline OSV archive ingestion.
- Added single-PR curated list onboarding guide `docs/ecosystem/curated_lists.md`, covered by `tests/unit/test_public_osv_feeds_and_packaging.py`.

## 1. Purpose & Architectural Decisions

- **Problem**: MCP advisories are trapped in an in-repo dataset with no public, machine-consumable OSV feed and no reproducible, verifiable release artifacts, limiting organic and programmatic discovery by scanners and security teams.
- **Decision (Section 3 of `native_upstream_attribution_report.md`)**: publish a **zero-push, high-long-term-pull** OSV v1.6.0 feed and release bundle, and onboard curated ecosystem lists with a **single, factual, style-compliant submission** — never repetitive PRs for minor catalog updates.
- **Feed contract**: one JSON file per `MCPVULN-YYYY-NNNN` ID with `schema_version: "1.6.0"`, `aliases`, `related`, `affected[].package.purl`, `ranges[]` (`ECOSYSTEM` + `GIT`), `database_specific`, and typed `references[]` (`ADVISORY`, `FIX`, `PACKAGE`).
- **Deterministic truth invariant**: for a given advisory dataset the exported records, archive byte layout, and `SHA256SUMS` are byte-identical across runs and machines; consumers abort rather than load an archive whose checksum does not match.
- **Zero-noise contract**: publishing a feed or list entry never pings maintainers; onboarding is a single human-authored submission with no recurring bot PRs.
- **Free/Pro boundary**: Free owns the exporter, packaging script, checksum verification, and onboarding templates. Pro owns automated ingest orchestration, cross-feed drift dashboards, and signed global posture reports.

## 2. Target Files

| File | Deliverable |
| :--- | :--- |
| `mcp-vulnerabilities/osv/` (exporter) | Deterministic OSV v1.6.0 per-record export (`MCPVULN-YYYY-NNNN.json`): `schema_version`, `aliases`, `related`, `affected[].package.purl`, `ranges[]` (`ECOSYSTEM` + `GIT`), `database_specific`, and typed `references[]` (`ADVISORY`/`FIX`/`PACKAGE`). |
| `scripts/package_osv_feed.py` | Deterministic `osv-records.zip` (with `mcp-vulnerabilities-osv.zip` compatibility alias) + `SHA256SUMS`, with optional Sigstore `cosign` / GitHub OIDC attestation. |
| `src/verity/data_fetcher.py` | Verify archive checksums against `SHA256SUMS` before loading; abort on mismatch; load valid archives offline. |
| `src/verity/lookup/index.py` | Index zipped OSV v1.6.0 feeds with parity to directory/snapshot ingestion. |
| `docs/ecosystem/curated_lists.md` | Single-submission onboarding guide and template for `awesome-mcp-servers` and MCP directories, with anti-spam cadence guardrail. |
| `tests/unit/test_public_osv_feeds_and_packaging.py` | New ATDD suite (below). |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-68.1` | OSV v1.6.0 per-record exporter emits valid `MCPVULN-YYYY-NNNN.json` files with `schema_version: "1.6.0"`, `aliases`, `related`, `affected[].package.purl`, `ranges[]` (`ECOSYSTEM` + `GIT`), and typed `references[]` (`ADVISORY`, `FIX`, `PACKAGE`). | Negative control: invalid reference types and missing `schema_version` are rejected rather than exported. | `unit` | `tests/unit/test_public_osv_feeds_and_packaging.py::test_osv_v160_record_export_and_schema` |
| `AC-68.2` | `scripts/package_osv_feed.py` builds deterministic `osv-records.zip` + `SHA256SUMS`, and `src/verity/data_fetcher.py` verifies archive checksums before loading. | Negative control: a `SHA256SUMS` mismatch aborts load; benign control: a valid archive loads offline cleanly. | `unit` | `tests/unit/test_public_osv_feeds_and_packaging.py::test_osv_release_zip_and_sha256sums_verification` |
| `AC-68.3` | Curated list onboarding guide and template (`docs/ecosystem/curated_lists.md`) pass markdown/parity checks with zero `@username` mentions and zero spammy/promotional claims, and document single-PR onboarding cadence. | Benign control: a compliant single factual entry passes; negative control: promotional language or repeated-entry cadence is rejected. | `unit` | `tests/unit/test_public_osv_feeds_and_packaging.py::test_curated_list_onboarding_template_compliance` |
| `AC-68.4` | Lint and the full unit suite pass. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_public_osv_feeds_and_packaging.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [x] `AC-68.1` verified green (OSV v1.6.0 per-record export + schema)
- [x] `AC-68.2` verified green (deterministic zip + `SHA256SUMS` verification)
- [x] `AC-68.3` verified green (curated-list onboarding template compliance)
- [x] `AC-68.4` verified green (`ruff` + full `pytest`)
- [x] Board #5 item `PVTI_lAHOD-xmQM4Br351zhOlHFU` synced & status updated
