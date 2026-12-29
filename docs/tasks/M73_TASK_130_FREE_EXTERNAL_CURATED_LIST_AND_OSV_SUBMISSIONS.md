---
task_id: M73
alias: TASK-130-FREE
title: "External Curated List & OSV.dev Feed Submissions"
status: Partially Done
priority: Low (P2)
size: XS
estimate_days: 1
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPiHwM
target_repos: [verityredteam-free, mcp-vulnerabilities]
free_pro_boundary: "Free: one-time, style-compliant community submissions to `awesome-mcp-servers` and public OSV.dev feed aggregators governed by `docs/ecosystem/curated_lists.md` and `validate_curated_list_submission`. Pro: enterprise feed syndication and partner portal onboarding."
acceptance_tiers: [unit, ruff]
---

# M73 (`TASK-130-FREE`): External Curated List & OSV.dev Feed Submissions

## 1. Purpose & Architectural Decisions

- **Problem**: `M68` (`TASK-125-FREE`) built the deterministic OSV v1.6.0 feed packager (`scripts/package_osv_feed.py`) and onboarding guide (`docs/ecosystem/curated_lists.md`), but the one-time external submissions to `awesome-mcp-servers` and public OSV.dev feed aggregators have not yet been executed and recorded.
- **Single-Submission Execution**: Prepare and execute one factual, style-compliant PR to `awesome-mcp-servers` (and register the public `mcp-vulnerabilities` OSV v1.6.0 feed URL / `osv-records.zip` release artifact with public OSV.dev feed aggregators), validated beforehand with `scripts/package_osv_feed.py::validate_curated_list_submission`.
- **Zero-Noise Contract**: Submit exactly once per target repository/aggregator; never open recurring automated PRs or ping maintainers by handle.
- **Free/Pro Boundary**: Free owns open-core community directory and public OSV.dev feed registration; Pro owns private enterprise feed syndication.

## 2. Target Files

| File | Change |
| :--- | :--- |
| `docs/ecosystem/curated_lists.md` | Record submitted PR/registration URLs, verification status, and one-time completion notes |
| `scripts/package_osv_feed.py` | Confirm `validate_curated_list_submission` passes on final submitted entry copy |
| `tests/unit/test_public_osv_feeds_and_packaging.py` | Verify submitted entry copy passes `validate_curated_list_submission` with zero anti-spam violations |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-73.1` | Final submitted `awesome-mcp-servers` entry passes `scripts/package_osv_feed.py::validate_curated_list_submission` (single factual line, zero superlatives, zero `@username` mentions, links to upstream project page). | Negative control: promotional superlatives or `@handle` mentions fail `validate_curated_list_submission`. | `unit` | `tests/unit/test_public_osv_feeds_and_packaging.py::test_curated_list_onboarding_template_compliance` |
| `AC-73.2` | External PR to `awesome-mcp-servers` and public OSV.dev feed registration are submitted once and recorded in `docs/ecosystem/curated_lists.md`. | Clean workspace docs parity and link checks pass. | `unit` | `tests/unit/test_documentation_parity.py` |
| `AC-73.3` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_public_osv_feeds_and_packaging.py tests/unit/test_documentation_parity.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [ ] `AC-73.1` verified (`validate_curated_list_submission` green on final copy)
- [ ] `AC-73.2` completed (`awesome-mcp-servers` PR & OSV.dev feed registration recorded in `docs/ecosystem/curated_lists.md`)
- [ ] `AC-73.3` verified green (`ruff` + full `pytest`)
- [ ] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPiHwM` synced & status updated
