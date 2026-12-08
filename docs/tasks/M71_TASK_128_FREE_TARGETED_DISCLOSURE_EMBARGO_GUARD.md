---
task_id: M71
alias: TASK-128-FREE
title: "Targeted Upstream Disclosure & Embargo Guard"
status: Not Done
priority: Medium (P1)
size: M
estimate_days: 3
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPiHls
target_repos: [verityredteam-free, mcp-vulnerabilities]
free_pro_boundary: "Free: repository SECURITY.md disclosure policy, pure-stdlib embargo state-machine validator (`scripts/check_embargo.py`), `embargo-guard.yml` CI workflow, and factual disclosure/issue templates. Pro: multi-org coordinated vulnerability disclosure (CVD) orchestration, SLA escalation timers, and enterprise advisory portals."
acceptance_tiers: [unit, ruff]
---

# M71 (`TASK-128-FREE`): Targeted Upstream Disclosure & Embargo Guard

## 1. Purpose & Architectural Decisions

- **Problem**: Publishing vulnerability advisories or opening upstream metadata issues without a deterministic embargo check risks premature zero-day exposure, missing `SECURITY.md` Private Vulnerability Reporting (PVR) preflight, or unreviewed maintainer outreach.
- **Disclosure State Machine (`scripts/check_embargo.py`)**: Enforce valid state transitions (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed` / `metadata-issue-opened`), reject skipping `pending-triage` or `embargoed` without an explicit `human_reviewed_by` sign-off, and verify PVR / `SECURITY.md` preflight checks before upstream disclosure artifacts can be marked ready.
- **Policy & Templates**: Define coordinated disclosure rules, embargo timelines, and contact channels in `SECURITY.md`, add standardized disclosure templates in `docs/ecosystem/disclosure_templates.md`, and add structured issue templates under `.github/ISSUE_TEMPLATE/`.
- **CI Guardrail (`.github/workflows/embargo-guard.yml`)**: Run `scripts/check_embargo.py` deterministically on PRs and workflow dispatches touching advisory/disclosure metadata without network calls in unit tests.
- **Deterministic Truth & Zero-Noise Invariant**: All state-machine transitions and preflight checks are pure-stdlib, deterministic, and offline-testable; templates avoid raw `@username` mentions or automated maintainer pings.
- **Free/Pro Boundary**: Free owns `SECURITY.md`, `scripts/check_embargo.py`, `embargo-guard.yml`, and disclosure templates; Pro owns enterprise multi-org CVD orchestration and SLA dashboards.

## 2. Target Files

| File | Change |
| :--- | :--- |
| `SECURITY.md` | Document coordinated vulnerability disclosure policy, PVR preflight, and embargo windows |
| `scripts/check_embargo.py` | Pure-stdlib embargo state-machine validator (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`), `human_reviewed_by` gate, and PVR/`SECURITY.md` preflight check |
| `.github/workflows/embargo-guard.yml` | CI workflow invoking `scripts/check_embargo.py` on disclosure/advisory changes |
| `docs/ecosystem/disclosure_templates.md` | Factual, mention-safe upstream disclosure and metadata-issue templates |
| `.github/ISSUE_TEMPLATE/` | Structured issue templates aligned with `SECURITY.md` and disclosure preflight |
| `tests/unit/test_embargo_guard.py` | Unit tests covering valid transitions, invalid jumps, missing `human_reviewed_by`, and PVR preflight failures |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-71.1` | `scripts/check_embargo.py` enforces valid state transitions (`not-applicable` -> `pending-triage` -> `embargoed` -> `disclosed`/`metadata-issue-opened`) and rejects out-of-order jumps. | Paired control: valid transition chain exits `0`; direct jump from `pending-triage` to `disclosed` exits non-zero. | `unit` | `tests/unit/test_embargo_guard.py::test_embargo_state_machine_transitions` |
| `AC-71.2` | `human_reviewed_by` and PVR / `SECURITY.md` preflight gates are required before advancing to `disclosed` or `metadata-issue-opened`. | Negative control: missing `human_reviewed_by` or incomplete PVR preflight fails validation cleanly. | `unit` | `tests/unit/test_embargo_guard.py::test_human_review_and_pvr_preflight_gates` |
| `AC-71.3` | `SECURITY.md`, `docs/ecosystem/disclosure_templates.md`, `.github/ISSUE_TEMPLATE/`, and `.github/workflows/embargo-guard.yml` exist and pass workflow/template hygiene checks (zero raw `@username` mentions). | Benign control: template lint passes; negative control: unquoted `@handle` in template fails check. | `unit` | `tests/unit/test_embargo_guard.py::test_disclosure_templates_and_workflow_hygiene` |
| `AC-71.4` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_embargo_guard.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [ ] `AC-71.1` implemented (`scripts/check_embargo.py` state machine)
- [ ] `AC-71.2` implemented (`human_reviewed_by` & PVR/`SECURITY.md` preflight gates)
- [ ] `AC-71.3` implemented (`SECURITY.md`, `docs/ecosystem/disclosure_templates.md`, `.github/ISSUE_TEMPLATE/`, `.github/workflows/embargo-guard.yml`)
- [ ] `AC-71.4` verified green (`ruff` + full `pytest`)
- [ ] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPiHls` synced & status updated
