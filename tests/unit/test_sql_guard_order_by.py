"""ATDD tests for M77: SqlSecurityGuard ORDER BY AST hardening."""

from __future__ import annotations

import pytest

from verity.mcp_library import SqlSecurityError, SqlSecurityGuard
from verity.mcp_server.handlers.database_guard import DatabaseGuardHandlerMixin

ALL_DIALECTS = (
    "postgres",
    "mysql",
    "sqlite",
    "duckdb",
    "tsql",
    "bigquery",
    "snowflake",
)

IF_DIALECTS = (
    "postgres",
    "mysql",
    "sqlite",
    "duckdb",
    "bigquery",
    "snowflake",
)

EXPECTED_RULE_ID = "DISALLOW_ORDER_BY_SUBQUERY"

DANGEROUS_ORDER_BY_QUERIES = (
    pytest.param(
        "SELECT revenue, units_sold FROM sales "
        "ORDER BY (SELECT CASE WHEN (1=1) THEN revenue ELSE units_sold END)",
        id="order_by_scalar_subquery_case",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY CASE WHEN 1=1 THEN revenue ELSE 0 END",
        id="order_by_case_expression",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY (SELECT 1)",
        id="order_by_constant_subquery",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY IIF(1=1, 1, 2)",
        id="order_by_iif_function",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY SLEEP(5)",
        id="order_by_sleep_side_effect",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY pg_sleep(5)",
        id="order_by_pg_sleep_side_effect",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY BENCHMARK(1000, MD5(1))",
        id="order_by_benchmark_side_effect",
    ),
)

DANGEROUS_IF_QUERIES = (
    pytest.param(
        "SELECT revenue FROM sales ORDER BY IF(1=1, 1, 2)",
        id="order_by_if_function",
    ),
)

DANGEROUS_STRUCTURAL_QUERIES = (
    pytest.param(
        "WITH cte AS (SELECT revenue FROM sales ORDER BY (SELECT 1)) "
        "SELECT * FROM cte",
        id="cte_order_by_subquery",
    ),
    pytest.param(
        "SELECT * FROM (SELECT revenue FROM sales "
        "ORDER BY CASE WHEN 1=1 THEN revenue ELSE 0 END) t",
        id="nested_subquery_order_by_case",
    ),
    pytest.param(
        "SELECT id FROM a UNION ALL SELECT id FROM b ORDER BY (SELECT 1)",
        id="union_order_by_subquery",
    ),
    pytest.param(
        "SELECT id, ROW_NUMBER() OVER "
        "(ORDER BY CASE WHEN 1=1 THEN id ELSE 0 END) FROM sales",
        id="window_order_by_case",
    ),
)

BENIGN_ORDER_BY_QUERIES = (
    pytest.param(
        "SELECT revenue FROM sales ORDER BY revenue DESC",
        id="plain_column_desc",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY 1",
        id="ordinal_position",
    ),
    pytest.param(
        "SELECT name FROM sales ORDER BY lower(name) ASC",
        id="lower_function_asc",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY revenue NULLS LAST",
        id="nulls_last",
    ),
    pytest.param(
        "SELECT revenue FROM sales ORDER BY COALESCE(revenue, 0) DESC",
        id="coalesce_function",
    ),
    pytest.param(
        "SELECT a, b FROM sales ORDER BY a ASC, b DESC",
        id="multi_column_ordering",
    ),
    pytest.param(
        "WITH cte AS (SELECT revenue FROM sales) "
        "SELECT * FROM cte ORDER BY revenue DESC",
        id="cte_benign_order_by",
    ),
    pytest.param(
        "SELECT id, ROW_NUMBER() OVER (ORDER BY created_at DESC) FROM sales",
        id="window_benign_order_by",
    ),
)


@pytest.mark.parametrize("dialect", ALL_DIALECTS)
@pytest.mark.parametrize("query", DANGEROUS_ORDER_BY_QUERIES)
def test_dangerous_order_by_queries_blocked(dialect: str, query: str) -> None:
    with pytest.raises(SqlSecurityError) as exc_info:
        SqlSecurityGuard.validate_single_select_statement(query, dialect=dialect)
    assert exc_info.value.rule_id == EXPECTED_RULE_ID


@pytest.mark.parametrize("dialect", IF_DIALECTS)
@pytest.mark.parametrize("query", DANGEROUS_IF_QUERIES)
def test_dangerous_if_order_by_queries_blocked(dialect: str, query: str) -> None:
    with pytest.raises(SqlSecurityError) as exc_info:
        SqlSecurityGuard.validate_single_select_statement(query, dialect=dialect)
    assert exc_info.value.rule_id == EXPECTED_RULE_ID


@pytest.mark.parametrize("dialect", ALL_DIALECTS)
@pytest.mark.parametrize("query", DANGEROUS_STRUCTURAL_QUERIES)
def test_dangerous_structural_order_by_blocked(dialect: str, query: str) -> None:
    with pytest.raises(SqlSecurityError) as exc_info:
        SqlSecurityGuard.validate_single_select_statement(query, dialect=dialect)
    assert exc_info.value.rule_id == EXPECTED_RULE_ID


@pytest.mark.parametrize("dialect", ALL_DIALECTS)
@pytest.mark.parametrize("query", BENIGN_ORDER_BY_QUERIES)
def test_benign_order_by_queries_allowed(dialect: str, query: str) -> None:
    SqlSecurityGuard.validate_single_select_statement(query, dialect=dialect)


def test_bigquery_bare_union_fails_closed() -> None:
    with pytest.raises(SqlSecurityError) as exc_info:
        SqlSecurityGuard.validate_single_select_statement(
            "SELECT id FROM a UNION SELECT id FROM b ORDER BY (SELECT 1)",
            dialect="bigquery",
        )
    assert "Malformed or unparseable SQL statement" in str(exc_info.value)
    assert exc_info.value.rule_id is None


class _Handler(DatabaseGuardHandlerMixin):
    pass


class TestHandlerOrderByIntegration:
    def test_mcp_handler_blocks_order_by_subquery(self) -> None:
        handler = _Handler()
        query = (
            "SELECT revenue, units_sold FROM sales "
            "ORDER BY (SELECT CASE WHEN (1=1) THEN revenue ELSE units_sold END)"
        )
        result = handler._execute_database_guard(
            {
                "action": "validate_sql_query",
                "options": {"sql_query": query, "dialect": "postgres"},
            }
        )
        assert result["verdict"] == "BLOCKED"
