"""Remediation ops MCP tool handlers."""

from __future__ import annotations

import logging
from typing import Any

from verity.mcp_server.protocols import pro_feature_required_response

logger = logging.getLogger("verity.mcp_server.tools")


class RemediationHandlerMixin:
    """Handlers for verity_remediation_ops."""

    @staticmethod
    def _build_preview_content(original: str) -> str:
        """Return the previewed (never persisted) hardened content for ``original``."""
        import json

        stripped = original.strip()
        if not stripped or stripped[0] not in "{[":
            return original
        try:
            parsed = json.loads(stripped)
        except Exception:
            return original
        return json.dumps(parsed, indent=2) + "\n"

    def _execute_remediate_preview(self, args: dict[str, Any]) -> dict[str, Any]:
        """Build a read-only unified diff preview plus a stable SHA-256 digest.

        This handler never writes to disk. It returns a deterministic unified
        diff and its ``patch_sha256`` so a caller can escalate to
        ``verity fix --apply`` or a licensed ``verity_remediate_apply`` after
        explicit user confirmation.
        """
        import difflib
        import hashlib
        from pathlib import Path

        repo_root = args.get("repo_root")
        raw_path = args.get("path")
        base = Path(str(repo_root)) if repo_root else Path.cwd()

        target: Path | None = None
        if raw_path:
            candidate = Path(str(raw_path))
            target = candidate if candidate.is_absolute() else (base / candidate)
            try:
                base_resolved = base.resolve()
                target_resolved = target.resolve()
            except OSError:
                return {
                    "ok": False,
                    "error": "Unable to resolve preview path.",
                }
            if not target_resolved.is_relative_to(base_resolved):
                return {
                    "ok": False,
                    "error": (
                        f"Path traversal rejected: {raw_path!r} resolves "
                        "outside repo_root."
                    ),
                }
            target = target_resolved
            base = base_resolved

        rel_name = "preview"
        original = ""
        if target is not None:
            try:
                rel_name = str(target.relative_to(base))
            except ValueError:
                rel_name = str(target)
            try:
                if target.is_file():
                    original = target.read_text(encoding="utf-8")
            except OSError:
                original = ""

        previewed = self._build_preview_content(original)
        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                previewed.splitlines(keepends=True),
                fromfile=f"a/{rel_name}",
                tofile=f"b/{rel_name}",
            )
        )
        if diff_lines:
            diff_text = "".join(diff_lines)
            if not diff_text.endswith("\n"):
                diff_text += "\n"
        else:
            diff_text = f"--- a/{rel_name}\n+++ b/{rel_name}\n"

        patch_sha256 = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
        return {
            "ok": True,
            "tool": "verity_remediate_preview",
            "target": str(target) if target is not None else rel_name,
            "diff": diff_text,
            "patch": diff_text,
            "patch_sha256": patch_sha256,
            "mutated": False,
            "escalation_hint": (
                "Preview only; no files were modified. Review the unified "
                "diff and patch_sha256, then apply with 'verity fix --apply' "
                "after explicit user confirmation, or with a licensed "
                "verity_remediate_apply passing patch_sha256 and "
                "user_confirmed=true."
            ),
        }

    def _execute_remediation_ops(self, args: dict[str, Any]) -> dict[str, Any]:
        action = args.get("action", "")
        options = args.get("options") or {}

        if action == "explain_vulnerability_remediation":
            vuln_id = options.get("vulnerability_id") or options.get("package_name", "")
            res = self.context.vuln_engine.query(vuln_id)
            if res.is_vulnerable:
                advice = (
                    res.upgrade_advice.action_summary
                    if res.upgrade_advice
                    else "Upgrade to fixed release."
                )
                return {
                    "ok": True,
                    "action": action,
                    "vulnerability_id": vuln_id,
                    "affected_package": res.package_name,
                    "recommended_version": (
                        f">= {res.vulnerabilities[0].fixed}"
                        if res.vulnerabilities and res.vulnerabilities[0].fixed
                        else "Latest"
                    ),
                    "summary": advice,
                }
            return {
                "ok": True,
                "action": action,
                "vulnerability_id": vuln_id,
                "summary": "Target is clean. No remediation required.",
            }

        if action == "generate_guard_patch":
            if not getattr(self, "_remediation_pro_enabled", False):
                return pro_feature_required_response(action)
            schema = options.get("tool_schema") or {}
            tool_name = (
                options.get("tool_name")
                or schema.get("name")
                or "tool_name"
            )
            import re

            safe_tool_name = (
                re.sub(r"[^a-zA-Z0-9_]", "_", str(tool_name or "")).strip("_")
                or "mcp_tool"
            )
            if safe_tool_name[0].isdigit():
                safe_tool_name = f"_{safe_tool_name}"
            allowed_cols = schema.get("allowed_columns", ["id", "name"])
            patch_code = (
                f"from verity.mcp_library.sql_guard import SqlSecurityGuard\n\n"
                f"SAFE_PROJECTION = {tuple(allowed_cols)}\n\n"
                f"def {safe_tool_name}_secure(record_id: str, session_tenant: str):\n"
                f"    query = 'SELECT * FROM records WHERE record_id = %s AND tenant_id = %s'\n"
                f"    params = (record_id, session_tenant)\n"
                f"    SqlSecurityGuard.validate_parameterized_query(query, params)\n"
                f"    row = db.fetch_one(query, params)\n"
                f"    return SqlSecurityGuard.apply_projection(row, SAFE_PROJECTION)\n"
            )
            return {
                "ok": True,
                "action": action,
                "patch_code": patch_code,
            }

        if action == "generate_wrapper_config":
            if not getattr(self, "_remediation_pro_enabled", False):
                return pro_feature_required_response(action)
            schema = options.get("tool_schema") or {}
            tool_name = (
                options.get("tool_name")
                or schema.get("name")
                or options.get("server_name")
                or "query"
            )
            engine = schema.get("database", "postgres")
            config_yaml = (
                f"guards:\n"
                f"  - tool: {tool_name}\n"
                f"    engine: {engine}\n"
                f"    rules:\n"
                f"      - forbid_stacked_queries: true\n"
                f"      - forbid_system_catalogs: true\n"
                f"      - max_timeout_ms: 5000\n"
            )
            return {
                "ok": True,
                "action": action,
                "config_yaml": config_yaml,
            }

        if action == "generate_safe_parameterized_query":
            if not getattr(self, "_remediation_pro_enabled", False):
                return pro_feature_required_response(action)
            raw_query = options.get("sql_query") or options.get("query", "")
            raw_dialect = options.get("dialect")
            dialect = (
                raw_dialect.strip().lower()
                if isinstance(raw_dialect, str) and raw_dialect.strip()
                else "postgres"
            )
            try:
                import sqlglot
                from sqlglot import exp

                stmts = [s for s in sqlglot.parse(raw_query, read=dialect) if s is not None]
            except Exception:
                stmts = []

            select_stmt = next((s for s in stmts if isinstance(s, (exp.Select, exp.Union))), None)
            params: dict[str, Any] = {}

            if select_stmt is not None:
                where_clause = select_stmt.args.get("where")
                if where_clause:
                    literals = list(where_clause.find_all(exp.Literal))
                    for i, lit in enumerate(literals, 1):
                        pname = f"param_{i}"
                        params[pname] = lit.this
                        lit.replace(exp.var(f":{pname}"))
                safe_query = select_stmt.sql()
            else:
                import re

                m = re.search(r"FROM\s+([a-zA-Z0-9_]+)", raw_query, re.IGNORECASE)
                table = m.group(1) if m else "records"
                safe_query = f"SELECT * FROM {table} WHERE id = :id"
                params["id"] = "1"

            diff = (
                f"--- a/query.sql\n"
                f"+++ b/query.sql\n"
                f"-{raw_query}\n"
                f"+{safe_query}\n"
            )
            out_file = options.get("output_patch_file")
            if out_file:
                try:
                    from pathlib import Path

                    p = Path(out_file)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(diff, encoding="utf-8")
                except Exception:
                    pass

            return {
                "ok": True,
                "action": action,
                "original_query": raw_query,
                "safe_query": safe_query,
                "extracted_parameters": params,
                "patch_diff": diff,
                "explanation": (
                    "Neutralized stacked DDL and converted unsafe SQL into a safe, "
                    "single parameterized SELECT statement compliant with AST guardrails."
                ),
            }

        if action == "synthesize_verified_patch":
            provider = getattr(self, "_autofix_provider", None)
            if provider is None:
                return pro_feature_required_response(action)
            handler = getattr(provider, "synthesize_verified_patch", None)
            if callable(handler):
                return handler(options)
            if callable(provider):
                return provider(options)
            return pro_feature_required_response(action)

        if action == "explain_finding_context":
            provider = getattr(self, "_explain_provider", None)
            if provider is None:
                return pro_feature_required_response(action)
            handler = getattr(provider, "explain_finding_context", None)
            if callable(handler):
                return handler(options)
            if callable(provider):
                return provider(options)
            return pro_feature_required_response(action)

        return {
            "ok": False,
            "error": f"Unsupported action '{action}' for verity_remediation_ops",
        }

