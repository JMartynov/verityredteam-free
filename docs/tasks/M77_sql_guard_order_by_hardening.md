---
task_id: M77
alias: TASK-134-FREE
title: "SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard"
status: Done
priority: High (P0)
size: S
estimate_days: 1
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhTclzc
target_repos: [verityredteam-free]
free_pro_boundary: "Free: deterministic AST inspection of exp.Order clauses blocking exp.Subquery, exp.Select, exp.Case, exp.If, and SLEEP/PG_SLEEP/BENCHMARK across all 7 SQL dialects (rule_id=DISALLOW_ORDER_BY_SUBQUERY). Pro: live DB canary & blind-timing oracles."
acceptance_tiers: [unit, ruff]
---

# M77 (`TASK-134-FREE`): SqlSecurityGuard ORDER BY Subquery, Conditional & Sleep AST Guard

## 1. Purpose & Architectural Decisions

- **Root Cause (Live Scenario 15)**: During live Scenario 15 testing, `SqlSecurityGuard.validate_single_select_statement` accepted read-only `SELECT` statements containing blind-exfiltration and time-delay payloads inside `ORDER BY` clauses — specifically correlated subqueries (`exp.Subquery` / `exp.Select`), conditional expressions (`exp.Case` / `exp.If`), and sleep/benchmark functions (`SLEEP`, `PG_SLEEP`, `BENCHMARK`). None of these matched the existing DDL/DML keyword deny list or system-catalog checks.
- **Solution**: Add a 7th sequential AST check in `src/verity/mcp_library/sql_guard.py` inside `validate_single_select_statement`:
  - Define `DISALLOWED_ORDER_BY_FUNCTIONS: frozenset[str] = frozenset({"SLEEP", "PG_SLEEP", "BENCHMARK"})`.
  - Walk every `exp.Order` node anywhere in the parsed statement AST (covering top-level queries, CTEs, subqueries, `UNION` branches, and window specifications).
  - For each `order_expr` in `order.expressions`, inspect `order_expr.find_all(exp.Subquery, exp.Select, exp.Case, exp.If, exp.Anonymous)`.
  - Raise `SqlSecurityError(..., rule_id="DISALLOW_ORDER_BY_SUBQUERY")` on any `exp.Subquery`, `exp.Select`, `exp.Case`, `exp.If`, or `exp.Anonymous` whose uppercased name is in `DISALLOWED_ORDER_BY_FUNCTIONS`.
  - Preserve benign `ORDER BY` forms (column names, aliases, positional integers, `ASC`/`DESC`, `NULLS FIRST`/`LAST`, simple arithmetic/expressions).
- **Merged Commit**: `99ae9b6` (`main`, following `ef6b135` locked ATDD tests and `5571d1b` initial implementation).
- **GitHub Project #5 Item**: `PVTI_lAHOD-xmQM4Br351zhTclzc`

## 2. Target Files

| File | Change |
| :--- | :--- |
| `src/verity/mcp_library/sql_guard.py` | Add `DISALLOWED_ORDER_BY_FUNCTIONS` class attribute and 7th sequential AST check (`rule_id="DISALLOW_ORDER_BY_SUBQUERY"`) inside `validate_single_select_statement`. |
| `tests/unit/test_sql_guard_order_by.py` | Locked ATDD suite (`6` parametrized test functions, `141` collected cases across all 7 dialects) verifying subquery, `CASE`/`IF`, and `SLEEP`/`PG_SLEEP`/`BENCHMARK` blocking plus benign `ORDER BY` controls. |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-77.1` | `ORDER BY` containing `exp.Subquery` or `exp.Select` raises `SqlSecurityError` with `rule_id="DISALLOW_ORDER_BY_SUBQUERY"` across all 7 dialects. | Benign `ORDER BY col ASC`, `ORDER BY 1 DESC`, and `NULLS LAST` remain allowed. | `unit` | `tests/unit/test_sql_guard_order_by.py` |
| `AC-77.2` | `ORDER BY` containing `exp.Case` or `exp.If` raises `SqlSecurityError` with `rule_id="DISALLOW_ORDER_BY_SUBQUERY"` across all 7 dialects. | Non-conditional column/alias ordering remains allowed. | `unit` | `tests/unit/test_sql_guard_order_by.py` |
| `AC-77.3` | `ORDER BY` containing `SLEEP`, `PG_SLEEP`, or `BENCHMARK` (including nested inside CTEs, subqueries, `UNION`, or window specs) raises `SqlSecurityError` with `rule_id="DISALLOW_ORDER_BY_SUBQUERY"`. | Ordinary function calls outside `DISALLOWED_ORDER_BY_FUNCTIONS` are not flagged by this check. | `unit` | `tests/unit/test_sql_guard_order_by.py` |
| `AC-77.4` | Full Free unit suite (`1387 passed, 1 skipped`), Pro regression (`74 passed`), and `ruff check` pass cleanly. | Zero regressions in existing dialect and MCP server tests. | `ruff` | `uv run pytest tests/ && uv run ruff check src tests` |

## 4. Verification Results

- `tests/unit/test_sql_guard_order_by.py`: `141` ATDD tests passed
- Full `verityredteam-free` suite: `1387 passed, 1 skipped`
- `verityredteam` Pro regression: `74 passed`
- `uv run ruff check src tests`: passed (0 errors)

## 5. Verification Commands

```bash
uv run pytest tests/unit/test_sql_guard_order_by.py -v
uv run pytest tests/
uv run ruff check src tests
```

## 6. Execution Checklist

- [x] `AC-77.1` implemented (`exp.Subquery` / `exp.Select` blocked in `exp.Order`)
- [x] `AC-77.2` implemented (`exp.Case` / `exp.If` blocked in `exp.Order`)
- [x] `AC-77.3` implemented (`DISALLOWED_ORDER_BY_FUNCTIONS` blocked in `exp.Order` across CTE/subquery/`UNION`/Window)
- [x] `AC-77.4` verified green (`141` ATDD tests, `1387 passed, 1 skipped` suite, `74 passed` Pro regression, `ruff` clean)
