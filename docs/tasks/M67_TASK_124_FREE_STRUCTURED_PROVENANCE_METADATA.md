---
task_id: M67
alias: TASK-124-FREE
title: "Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation)"
status: Done
priority: Medium (P1)
size: M
estimate_days: 3
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhOlHDs
target_repos: [verityredteam-free, mcp-fingerprints, mcp-vulnerabilities]
free_pro_boundary: "Free: canonical `MCPFingerprintRecord` Draft 2020-12 schema, PURL/SHA/Rekor normalization, OSV `aliases`/`related` hygiene, canonical Git trailers, and the `validate-provenance.yml` CI guardrail. Pro: fleet-wide provenance dashboards, cross-repo drift detection, and signed global posture attestations."
source_research:
  - docs/reports/native_upstream_attribution_report.md
acceptance_tiers: [unit, ruff]
---

# M67 (`TASK-124-FREE`): Structured Provenance Metadata (PURL, Rekor, Git Trailers & CI Validation)

## Status Note (`Done`, `v0.2.16`)

- Shipped in `v0.2.16` (`verity-redteam-core==0.2.16`).
- Added `normalize_purl` and `validate_fingerprint_provenance_record` in `src/verity/fingerprint/schema_validator.py` (`PassportSchemaValidator`) enforcing normalized `pypi`/`npm`/`github` PURLs, 40-char lowercase `commit_sha`, `upstream.repo_url`, and Sigstore Rekor fields.
- Added `normalize_osv_aliases_related` and Sigstore/manifest verification parameters in `src/verity/data_fetcher.py`, keeping identical `aliases` separate from adjacent `related` references.
- Added stdlib `scripts/check_git_trailers.py` and `.github/workflows/validate-provenance.yml` (plus provenance trailers in `.github/workflows/upstream-sync.yml`), covered by `tests/unit/test_structured_provenance_metadata.py`.

## 1. Purpose & Architectural Decisions

- **Problem**: routine fingerprint and advisory ingests rely on ad-hoc, human-readable metadata with no machine-checkable provenance, risking inaccurate PURLs, truncated commit SHAs, lost Sigstore Rekor coordinates, and conflation of identical versus adjacent OSV identifiers.
- **Decision (Section 1 of `native_upstream_attribution_report.md`)**: make structured provenance metadata the **default for 95%+ of updates** — passive, zero-inbox-ping attribution with strict machine validation — reserving targeted GitHub signals (M69) and public OSV feeds (M68) for the actionable 5%.
- **Two-layer split**: (1) canonical data records (`MCPFingerprintRecord` JSON/YAML in-repo + OSV-compatible exports); (2) human-readable release notes and commit trailers, CI-validated so they cannot drift from the canonical records.
- **Deterministic truth invariant**: for any given record set, the normalized PURL, `commit_sha`, Rekor fields, and the `aliases`/`related` partition are identical across runs and machines; validation rejects rather than silently coerces malformed input.
- **Alias hygiene**: `aliases` strictly for **identical** vulnerabilities; `related` for **adjacent** ones — never conflated.
- **Zero-noise contract**: provenance validation is passive — it never posts to upstream threads or pings maintainers; failures surface only in CI logs and PR output.
- **Free/Pro boundary**: Free owns the canonical schema, normalization, trailers, and CI guardrail. Pro owns fleet-wide provenance dashboards, cross-repo drift detection, and signed global posture attestations.

## 2. Target Files

| File | Deliverable |
| :--- | :--- |
| `mcp-fingerprints/schemas/mcp-fingerprint-record.schema.json` | Draft 2020-12 `MCPFingerprintRecord` schema: `id` matching `^mcpfp-[a-z0-9-]+$`, GitHub-form `upstream.repo_url`, normalized `upstream.purl` (`pypi`/`npm`/`github`), 40-char lowercase hex `upstream.commit_sha`, `tag`, `registry_refs`, and `provenance` (`observed_at`, `method`, `sigstore`) with `rekor_log_index`, `rekor_log_id`, `integrated_time`, `certificate_san`, `certificate_issuer`, `bundle_sha256`. |
| `src/verity/fingerprint/schema_validator.py` | `PassportSchemaValidator` provenance checks: PURL syntax and normalization, 40-char SHA, required `upstream.repo_url`, and Rekor field well-formedness. |
| `src/verity/fingerprint/models.py` | Normalized PURL/SHA fields and preserved `sigstore` Rekor coordinates on re-exported upstream models. |
| `src/verity/data_fetcher.py` | OSV `aliases` vs `related` normalization and Sigstore Rekor metadata preservation on ingest/export. |
| `scripts/check_git_trailers.py` | Stdlib validator enforcing `Upstream-Repo`, `Upstream-Commit`, `Package-PURL`, `Rekor-Log-Index` trailers and rejecting raw `@username` mentions in commit messages and data JSON files. |
| `.github/workflows/validate-provenance.yml` | CI using `actions/checkout@v5` and `astral-sh/setup-uv@v6` to validate JSON schemas, PURL syntax, 40-char SHAs, and commit/PR/data `@`-mention hygiene. |
| `tests/unit/test_structured_provenance_metadata.py` | New ATDD suite (below). |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-67.1` | `MCPFingerprintRecord` schema and validator in `src/verity/fingerprint/schema_validator.py` accept valid `pypi`/`npm`/`github` PURLs, 40-char lowercase SHAs, and complete Rekor fields. | Negative control: malformed PURLs, short/uppercase SHAs, and missing `upstream.repo_url` are rejected with actionable errors. | `unit` | `tests/unit/test_structured_provenance_metadata.py::test_fingerprint_provenance_schema_and_purl_normalization` |
| `AC-67.2` | `src/verity/data_fetcher.py` keeps identical IDs in OSV `aliases` and adjacent references in `related` without conflation, and preserves Sigstore Rekor metadata (`rekor_log_index`, `rekor_log_id`, `integrated_time`, `certificate_san`, `certificate_issuer`, `bundle_sha256`) across ingest. | Benign control: a record with only `related` refs never populates `aliases`; a record with no Rekor metadata round-trips unchanged. | `unit` | `tests/unit/test_structured_provenance_metadata.py::test_osv_aliases_related_and_rekor_preservation` |
| `AC-67.3` | `scripts/check_git_trailers.py` and `.github/workflows/validate-provenance.yml` enforce `Upstream-Repo`/`Upstream-Commit`/`Package-PURL`/`Rekor-Log-Index` trailers, and reject raw `@username` mentions in commit messages and data JSON files. | Benign control: backticked handles (`` `@username` ``), bare emails, and clean trailer-only messages pass unchanged. | `unit` | `tests/unit/test_structured_provenance_metadata.py::test_git_trailers_and_provenance_workflow_guard` |
| `AC-67.4` | Lint and the full unit suite pass. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_structured_provenance_metadata.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [x] `AC-67.1` verified green (`MCPFingerprintRecord` schema + PURL/SHA/Rekor validator)
- [x] `AC-67.2` verified green (OSV `aliases`/`related` hygiene + Rekor preservation)
- [x] `AC-67.3` verified green (Git trailers + `validate-provenance.yml` `@`-mention guard)
- [x] `AC-67.4` verified green (`ruff` + full `pytest`)
- [x] Board #5 item `PVTI_lAHOD-xmQM4Br351zhOlHDs` synced & status updated

## Extension Note (Human-Readable Per-Package Delta & `RELEASE_DELTA.md`)

- Extended across the three-repo provenance chain (`mcp-fingerprints` `c417881f`, `mcp-vulnerabilities` `6466b74`, and `verityredteam-free` `cec1155`) so every sync PR and GitHub release carries human-readable per-package deltas alongside structured provenance trailers.
- **Human-readable per-package lists**:
  - `mcp-fingerprints` (`scripts/format_sync_delta.py` in `c417881f`): renders **Added Servers** and **Updated Servers** lists (with PURL, commit/version, and changed fields) into sync PR bodies and attaches `RELEASE_DELTA.md` on releases.
  - `mcp-vulnerabilities` (`src/mcp_vulnerabilities/provenance.py` + `scripts/format_sync_delta.py` in `6466b74`): renders **New Vulnerabilities** and **Fixed Vulnerabilities** lists (with CVE/GHSA/OSV IDs, affected packages, and fixed versions), attaches `RELEASE_DELTA.md` on releases, and propagates upstream `mcp-fingerprints` deltas during cross-repo syncs.
- **Verbatim `RELEASE_DELTA.md` chaining & 50,000-char caps**: `verityredteam-free` (`scripts/format_upstream_delta.py` in `cec1155`) embeds upstream `RELEASE_DELTA.md` sections verbatim while enforcing `@`-mention sanitization and deterministic `50,000`-character PR/release body caps (`MAX_CHARS = 50_000` / `MAX_SYNC_DELTA_CHARS = 50_000` / `DEFAULT_MAX_CHARS = 50_000`) with a pointer to full attached `RELEASE_DELTA.md` assets when truncated.
- **`upstream-sync.yml` release `.json.gz` download fix**: updated `.github/workflows/upstream-sync.yml` (`cec1155`) to resolve pinned `mcp-vulnerabilities` and `mcp-fingerprints` versions from `uv.lock`, download `passports.json.gz`, `vulnerabilities.json.gz`, `SHA256SUMS.txt`, and `RELEASE_DELTA.md` directly from GitHub Releases, and verify SHA-256 checksums via `scripts/format_upstream_delta.py verify` before committing snapshot updates.

