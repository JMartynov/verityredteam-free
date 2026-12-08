---
task_id: M75
alias: TASK-132-FREE
title: "OSV.dev & Downstream Consumer Verification"
status: Not Done
priority: Medium (P1)
size: S
estimate_days: 2
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPiH6U
target_repos: [verityredteam-free, mcp-vulnerabilities]
free_pro_boundary: "Free: end-to-end verification of `mcp-vulnerabilities-osv.zip` / `osv-records.zip` against downstream OSV consumers (`osv-scanner` offline/feed mode in CI / `e2e-containers.yml` and `tests/unit/test_osv_consumer_parity.py`). Pro: multi-feed enterprise OSV aggregation and compliance attestation dashboards."
acceptance_tiers: [unit, ruff, container]
---

# M75 (`TASK-132-FREE`): OSV.dev & Downstream Consumer Verification

## 1. Purpose & Architectural Decisions

- **Problem**: While `M68` (`TASK-125-FREE`) verifies `osv-records.zip` / `mcp-vulnerabilities-osv.zip` internally via `scripts/package_osv_feed.py` and `VulnerabilityIndex.load_from_osv_archive`, we have not yet verified end-to-end ingestion of those exported OSV v1.6.0 bundles using an external downstream consumer (`osv-scanner` offline/local-database mode) in CI / `e2e-containers.yml`.
- **Consumer Parity Verification**:
  - Run `osv-scanner` in offline/local-feed mode against packaged `osv-records.zip` / `mcp-vulnerabilities-osv.zip` in CI / `.github/workflows/e2e-containers.yml` (and container verification scripts), proving external OSV v1.6.0 schema compatibility (`schema_version`, `affected[].package.purl`, `ranges[]`, `aliases`, `related`, `references[]`).
  - Add deterministic unit & schema-parity tests in `tests/unit/test_osv_consumer_parity.py` verifying that packaged OSV ZIP records match `VulnerabilityIndex` lookup verdicts on known vulnerable and benign control packages.
- **Deterministic Truth & Offline Invariant**: Verification runs cleanly offline using `SHA256SUMS`-verified archives and fixture lockfiles/SBOMs with zero live network dependency in unit tests.
- **Free/Pro Boundary**: Free owns OSV v1.6.0 archive consumer parity and `osv-scanner` offline E2E verification; Pro owns multi-feed enterprise aggregation and compliance reporting.

## 2. Target Files

| File | Change |
| :--- | :--- |
| `.github/workflows/e2e-containers.yml` | Add offline `osv-scanner` feed ingestion verification step consuming `mcp-vulnerabilities-osv.zip` / `osv-records.zip` |
| `tests/e2e_containers/` | Fixture SBOM/lockfile and consumer verification assertions for `osv-scanner` offline parity |
| `tests/unit/test_osv_consumer_parity.py` | Deterministic unit tests verifying OSV archive schema fields, `VulnerabilityIndex` parity, and benign/vulnerable control expectations |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-75.1` | Packaged `mcp-vulnerabilities-osv.zip` / `osv-records.zip` validates cleanly for `osv-scanner` offline/feed ingestion (valid OSV v1.6.0 records, `SHA256SUMS` match, non-empty `affected[].package.purl` and `ranges[]`). | Negative control: malformed OSV JSON or tampered ZIP fails `SHA256SUMS` / schema parity check before ingestion. | `unit` | `tests/unit/test_osv_consumer_parity.py::test_osv_archive_consumer_schema_and_checksum` |
| `AC-75.2` | Offline `osv-scanner` verdict on fixture vulnerable & benign packages matches `VulnerabilityIndex.load_from_osv_archive` parity. | Paired control: vulnerable PURL/version fixture reports matching advisory ID; patched/benign control reports zero advisories. | `unit` / `container` | `tests/unit/test_osv_consumer_parity.py::test_osv_consumer_matches_vulnerability_index` |
| `AC-75.3` | `.github/workflows/e2e-containers.yml` exercises end-to-end offline `osv-scanner` ingestion against the packaged OSV archive while respecting workflow hygiene. | Workflow hygiene check passes cleanly. | `unit` / `container` | `tests/unit/test_workflow_hygiene.py`, `.github/workflows/e2e-containers.yml` |
| `AC-75.4` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_osv_consumer_parity.py tests/unit/test_workflow_hygiene.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [ ] `AC-75.1` implemented (`mcp-vulnerabilities-osv.zip` / `osv-records.zip` consumer schema & checksum parity)
- [ ] `AC-75.2` implemented (`tests/unit/test_osv_consumer_parity.py` matching `VulnerabilityIndex` & fixture controls)
- [ ] `AC-75.3` implemented (`.github/workflows/e2e-containers.yml` offline `osv-scanner` ingestion step)
- [ ] `AC-75.4` verified green (`ruff` + full `pytest`)
- [ ] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPiH6U` synced & status updated
