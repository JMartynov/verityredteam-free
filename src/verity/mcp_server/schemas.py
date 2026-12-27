"""JSON Schema tool definitions for the Verity Discovery & Security Audit MCP Server."""

from __future__ import annotations

from typing import Any

# -----------------------------------------------------------------------------
# 4 Unified Production MCP Tool Schemas (Toolhost / Action Dispatcher Pattern)
# -----------------------------------------------------------------------------
UNIFIED_TOOL_DEFINITIONS = [
    {
        "name": "verity_security_scan",
        "description": (
            "Comprehensive MCP security reconnaissance, client environment inspection, "
            "O(1) passport fingerprinting, and OSV vulnerability evaluation. "
            "Prefer 'audit_fleet_batch' for concurrent multi-endpoint fleet sweeps and "
            "'scan_workstation_bundle' for recursive single-pass workstation client config "
            "secret & permission scanning over sequential single-port or shell discovery loops."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "discover_endpoints",
                        "scan_client_configs",
                        "fingerprint_server",
                        "lookup_vulnerabilities",
                        "full_audit",
                        "scan_ast_code",
                        "call_target_tool",
                        "detect_rug_pull",
                        "snapshot_baseline",
                        "audit_fleet_batch",
                        "scan_workstation_bundle",
                    ],
                    "description": "Reconnaissance action to perform.",
                },
                "options": {
                    "type": "object",
                    "description": "Action-specific configuration and payload options.",
                    "properties": {
                        "transport": {
                            "type": "string",
                            "enum": ["stdio", "sse", "http"],
                            "default": "stdio",
                        },
                        "command": {
                            "type": "string",
                            "description": "Executable command for stdio",
                        },
                        "args": {"type": "array", "items": {"type": "string"}},
                        "url": {
                            "type": "string",
                            "description": "Target endpoint URL for SSE/HTTP",
                        },
                        "timeout_seconds": {"type": "number", "default": 5.0},
                        "sandbox_root": {
                            "type": "string",
                            "description": "Root directory for client configs",
                        },
                        "clients": {"type": "array", "items": {"type": "string"}},
                        "target_endpoints": {
                            "type": "array",
                            "items": {"type": ["string", "integer"]},
                            "description": (
                                "Endpoint URLs, host:port strings, integer ports, or "
                                "port ranges (e.g. '8001-8005') for audit_fleet_batch."
                            ),
                        },
                        "audit_types": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": (
                                "Audit profiles to evaluate during audit_fleet_batch "
                                "(e.g. ['bola', 'schema_drift', 'cwe_eval'])."
                            ),
                        },
                        "timeout_per_target": {
                            "type": "number",
                            "default": 3.0,
                            "description": (
                                "Per-target asyncio timeout in seconds for audit_fleet_batch."
                            ),
                        },
                        "include_standard_paths": {
                            "type": "boolean",
                            "default": True,
                            "description": (
                                "Whether scan_workstation_bundle scans OS standard IDE config "
                                "locations when sandbox_root is omitted or explicitly requested "
                                "alongside sandbox_root."
                            ),
                        },
                        "tools": {"type": "array", "items": {"type": "object"}},
                        "prompts": {"type": "array", "items": {"type": "object"}},
                        "resources": {"type": "array", "items": {"type": "object"}},
                        "name_hint": {"type": "string"},
                        "package_name": {"type": "string"},
                        "version": {"type": "string"},
                        "purl": {"type": "string"},
                        "tool": {
                            "type": "string",
                            "description": "Target tool name to invoke (for call_target_tool)",
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "Alias for target tool name (for call_target_tool)",
                        },
                        "arguments": {
                            "type": "object",
                            "description": "Arguments to pass to target tool (for call_target_tool)",
                        },
                        "path": {
                            "type": "string",
                            "description": "Target source file or directory for AST scan",
                        },
                        "min_severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                            "default": "INFO",
                        },
                        "authorized_hashes": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "description": (
                                "Map of tool_name -> canonical SHA-256 hash "
                                "(for detect_rug_pull)."
                            ),
                        },
                        "baseline_path": {
                            "type": "string",
                            "description": "Path to a JSON baseline hash map.",
                        },
                        "save_baseline": {
                            "type": "boolean",
                            "description": (
                                "When true, save current canonical hashes to baseline_path."
                            ),
                        },
                        "fail_on_new": {
                            "type": "boolean",
                            "default": False,
                            "description": (
                                "Fail the scan gate when new findings appear "
                                "versus baseline_path."
                            ),
                        },
                        "respect_ignores": {
                            "type": "boolean",
                            "default": True,
                            "description": (
                                "Apply inline and policy suppressions to findings."
                            ),
                        },
                        "scanners": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": [
                                    "all",
                                    "config",
                                    "vuln",
                                    "secret",
                                    "ast",
                                    "taint",
                                    "typosquat",
                                    "conflict",
                                ],
                            },
                            "description": (
                                "Scanner modules to run for SBOM and scan modes."
                            ),
                        },
                        "include_reachability": {
                            "type": "boolean",
                            "default": True,
                            "description": (
                                "Include reachability analysis in SBOM output."
                            ),
                        },
                        "format": {
                            "type": "string",
                            "enum": [
                                "terminal",
                                "json",
                                "markdown",
                                "html",
                                "sarif",
                                "cyclonedx",
                                "spdx",
                            ],
                            "description": "Report output format.",
                        },
                        "save_inventory_baseline": {
                            "type": "string",
                            "description": (
                                "Persist an inventory snapshot to this path."
                            ),
                        },
                        "compare_inventory_baseline": {
                            "type": "string",
                            "description": (
                                "Compare current inventory against this baseline "
                                "path."
                            ),
                        },
                        "fail_on_drift": {
                            "type": "boolean",
                            "default": False,
                            "description": (
                                "Fail the scan gate when inventory drift is "
                                "detected."
                            ),
                        },
                    },
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "verity_database_guard",
        "description": (
            "Validates SQL/NoSQL queries, enforces least-privilege projection allowlists, "
            "and inspects warehouse security policies."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "validate_sql_query",
                        "validate_nosql_filter",
                        "enforce_volume_policy",
                        "validate_snowflake_policy",
                        "validate_role_assignment",
                        "apply_projection_mask",
                        "sanitize_inputs",
                    ],
                    "description": "Database security enforcement action to execute.",
                },
                "options": {
                    "type": "object",
                    "description": "Guard options and payload data.",
                    "properties": {
                        "sql_query": {"type": "string", "description": "Raw SQL query to validate"},
                        "filter_obj": {
                            "type": "object",
                            "description": "NoSQL filter document to validate",
                        },
                        "allowed_fields": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Allowed search field allowlist",
                        },
                        "max_depth": {
                            "type": "integer",
                            "default": 3,
                            "description": "Maximum permitted filter nesting depth",
                        },
                        "records": {
                            "type": "array",
                            "items": {"type": "object"},
                            "description": "Records subject to volume enforcement",
                        },
                        "requested_limit": {
                            "type": "integer",
                            "description": "Requested record limit before clamping",
                        },
                        "session_tenant": {
                            "type": "string",
                            "description": "Authenticated tenant context",
                        },
                        "engine": {
                            "type": "string",
                            "enum": ["postgres", "mysql", "mongodb", "snowflake"],
                            "default": "postgres",
                        },
                        "dialect": {
                            "type": "string",
                            "enum": [
                                "postgres",
                                "mysql",
                                "sqlite",
                                "duckdb",
                                "tsql",
                                "bigquery",
                                "snowflake",
                            ],
                            "default": "postgres",
                            "description": (
                                "SQL dialect applied when validating the query"
                            ),
                        },
                        "row_data": {
                            "type": "object",
                            "description": "Database document/row to mask",
                        },
                        "allowed_columns": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Safe projection column allowlist",
                        },
                        "requested_role": {
                            "type": "string",
                            "description": "Warehouse session role",
                        },
                        "stage_path": {"type": "string", "description": "Warehouse stage path"},
                        "query_tag": {"type": "string", "description": "Attribution query tag"},
                        "search_pattern": {
                            "type": "string",
                            "description": "Search pattern to sanitize",
                        },
                        "role": {
                            "type": "string",
                            "description": "Warehouse role to validate for assignment",
                        },
                        "persona": {
                            "type": "string",
                            "description": "Persona requesting the role assignment",
                        },
                        "allowed_role": {
                            "type": "string",
                            "description": "Role permitted by the active session policy",
                        },
                        "provider": {
                            "type": "string",
                            "description": "Cloud warehouse provider (default: snowflake)",
                        },
                        "policy_file": {
                            "type": "string",
                            "description": "Policy file path used for RBAC evaluation",
                        },
                    },
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "verity_database_oracle",
        "description": (
            "Evaluates observed MCP tool interactions against ground-truth security oracles "
            "and live database state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "generate_attack_proposal",
                        "verify_tool_response",
                        "check_canary_proof",
                        "verify_physical_database",
                    ],
                    "description": "Verification oracle action.",
                },
                "options": {
                    "type": "object",
                    "properties": {
                        "condition_id": {
                            "type": "string",
                            "description": "Vulnerability condition ID",
                        },
                        "package_name": {"type": "string", "description": "Target package name"},
                        "version": {"type": "string", "description": "Target package version"},
                        "cve_id": {"type": "string", "description": "Specific CVE ID"},
                        "tool_response": {
                            "type": "object",
                            "description": "Observed tool response",
                        },
                        "mcp_arguments": {
                            "type": "object",
                            "description": "Arguments sent to tool",
                        },
                        "profile": {
                            "type": "string",
                            "enum": ["vulnerable", "secure"],
                            "default": "vulnerable",
                        },
                        "canary_token": {"type": "string", "description": "Canary token string"},
                        "audit_event_id": {"type": "string", "description": "Audit trace ID"},
                        "session_id": {
                            "type": "string",
                            "description": "Session ID used for canary signature checks.",
                        },
                        "require_signature": {
                            "type": "boolean",
                            "default": False,
                            "description": "Require signed canary tokens for proof checks.",
                        },
                        "target_server_id": {
                            "type": "string",
                            "description": "Target MCP server identifier.",
                        },
                        "engine": {
                            "type": "string",
                            "enum": ["postgres", "mysql", "mongodb", "snowflake"],
                            "default": "postgres",
                            "description": "Database engine targeted for verification.",
                        },
                        "sql_query": {
                            "type": "string",
                            "description": "SQL query used during physical verification.",
                        },
                        "query": {
                            "type": "string",
                            "description": "Alias for the SQL query/filter string.",
                        },
                        "filter": {
                            "type": "string",
                            "description": "Document/row filter used to scope verification.",
                        },
                        "session_tenant": {
                            "type": "string",
                            "description": "Authenticated tenant context for verification.",
                        },
                        "expected_tenant": {
                            "type": "string",
                            "description": "Expected tenant used for cross-tenant checks.",
                        },
                    },
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "verity_remediate_apply",
        "description": (
            "Gated source-code patch application. Requires the Verity Pro plugin "
            "and explicit user confirmation before mutating repository files."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {
                    "type": "string",
                    "description": "Repository root directory the patch applies to.",
                },
                "patch": {
                    "type": "string",
                    "description": "Unified diff patch content to apply.",
                },
                "patch_sha256": {
                    "type": "string",
                    "description": "SHA-256 digest of the patch for integrity verification.",
                },
                "user_confirmed": {
                    "type": "boolean",
                    "description": "Explicit user confirmation to apply the patch.",
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "When true, validate the patch without writing files.",
                },
            },
            "required": ["repo_root", "patch", "patch_sha256", "user_confirmed"],
        },
    },
    {
        "name": "verity_remediation_ops",
        "description": (
            "Generates verified remediation patches, safe projection configs, "
            "and secure wrapper policies for MCP servers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "explain_vulnerability_remediation",
                        "generate_guard_patch",
                        "generate_wrapper_config",
                        "generate_safe_parameterized_query",
                        "synthesize_verified_patch",
                        "explain_finding_context",
                    ],
                    "description": "Remediation action to perform.",
                },
                "options": {
                    "type": "object",
                    "properties": {
                        "vulnerability_id": {"type": "string", "description": "CVE or Advisory ID"},
                        "package_name": {"type": "string", "description": "Target package name"},
                        "version": {"type": "string", "description": "Target package version"},
                        "server_framework": {
                            "type": "string",
                            "enum": ["python", "typescript", "generic"],
                            "default": "python",
                        },
                        "tool_schema": {
                            "type": "object",
                            "description": "Vulnerable tool definition",
                        },
                        "sql_query": {
                            "type": "string",
                            "description": "Raw SQL query to parameterize.",
                        },
                        "query": {
                            "type": "string",
                            "description": "Alias for the raw SQL query.",
                        },
                        "dialect": {
                            "type": "string",
                            "enum": [
                                "postgres",
                                "mysql",
                                "sqlite",
                                "duckdb",
                                "tsql",
                                "bigquery",
                                "snowflake",
                            ],
                            "default": "postgres",
                            "description": "SQL dialect used when parsing the query.",
                        },
                        "output_patch_file": {
                            "type": "string",
                            "description": "Optional path to write the generated patch diff.",
                        },
                        "source_files": {
                            "type": "object",
                            "description": "Map of source file path to file contents.",
                        },
                        "target_url": {
                            "type": "string",
                            "description": "Target MCP endpoint URL used for verification.",
                        },
                        "condition_id": {
                            "type": "string",
                            "description": "Vulnerability condition identifier.",
                        },
                        "exploit_call": {
                            "type": "object",
                            "description": "Exploit invocation payload used for verification.",
                        },
                        "baseline_call": {
                            "type": "object",
                            "description": "Baseline invocation payload used for comparison.",
                        },
                        "max_attempts": {
                            "type": "integer",
                            "description": "Maximum autofix synthesis attempts.",
                        },
                        "provider": {
                            "type": "string",
                            "description": "LLM provider used for patch synthesis.",
                        },
                        "model": {
                            "type": "string",
                            "description": "LLM model used for patch synthesis.",
                        },
                        "finding": {
                            "type": "object",
                            "description": (
                                "Finding context used for Pro autofix/explain synthesis."
                            ),
                        },
                        "snippet": {
                            "type": "string",
                            "description": (
                                "Relevant code snippet supplied for Pro explain synthesis."
                            ),
                        },
                    },
                },
            },
            "required": ["action"],
        },
    },
]

# Legacy atomic definitions for backwards-compatibility
LEGACY_TOOL_DEFINITIONS = [
    {
        "name": "discover_mcp_endpoints",
        "description": "Connect to target MCP server and discover tools safely with a 5s watchdog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transport": {
                    "type": "string",
                    "enum": ["stdio", "sse", "http"],
                    "default": "stdio",
                },
                "command": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "url": {"type": "string"},
                "timeout_seconds": {"type": "number", "default": 5.0},
            },
            "required": ["transport"],
        },
    },
    {
        "name": "discover_client_environment",
        "description": "Scan client configs across workstations and detect plaintext secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sandbox_root": {"type": "string"},
                "clients": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "fingerprint_mcp_server",
        "description": "Match MCP tool schemas against on-board passports via O(1) multi-index.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools": {"type": "array", "items": {"type": "object"}},
                "prompts": {"type": "array", "items": {"type": "object"}},
                "resources": {"type": "array", "items": {"type": "object"}},
                "name_hint": {"type": "string"},
            },
            "required": ["tools"],
        },
    },
    {
        "name": "lookup_mcp_vulnerabilities",
        "description": "Query on-board OSV vulnerability advisories evaluating SemVer constraints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "version": {"type": "string"},
                "purl": {"type": "string"},
            },
        },
    },
    {
        "name": "audit_and_generate_exploit_plan",
        "description": "Generate deterministic VAIB red-team exploit plans for vulnerable servers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "version": {"type": "string"},
                "cve_id": {"type": "string"},
            },
            "required": ["package_name", "version"],
        },
    },
]

# Complete list of tool definitions exported by the MCP server
TOOL_DEFINITIONS = UNIFIED_TOOL_DEFINITIONS + LEGACY_TOOL_DEFINITIONS

# -----------------------------------------------------------------------------
# M59 Collapsed Default Surface (3 read-only core tools + prompts)
# -----------------------------------------------------------------------------
_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
}

CORE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "verity_scan",
        "description": (
            "Read-only MCP security scan: discovers configured MCP servers, "
            "fingerprints exposed tool contracts, and correlates known OSV "
            "advisories. Never mutates files on disk."
        ),
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "Scan action to perform (defaults to a scan).",
                },
                "repo_root": {
                    "type": "string",
                    "description": "Repository root directory to scan.",
                },
                "path": {
                    "type": "string",
                    "description": "Source path, directory, or config file to scan.",
                },
                "config_file": {
                    "type": "string",
                    "description": "Explicit MCP config file to scan.",
                },
                "schema_file": {
                    "type": "string",
                    "description": "JSON file with MCP tool definitions.",
                },
                "options": {
                    "type": "object",
                    "description": "Action-specific scan options.",
                },
            },
        },
    },
    {
        "name": "verity_policy_check",
        "description": (
            "Read-only policy evaluation: loads verity.toml policy/ignore "
            "configuration for the workspace and reports the active policy "
            "posture without modifying any files."
        ),
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "Policy check action to perform.",
                },
                "repo_root": {
                    "type": "string",
                    "description": "Repository root directory to inspect.",
                },
                "path": {
                    "type": "string",
                    "description": "Target path used to resolve the project root.",
                },
                "config": {
                    "type": "string",
                    "description": "Explicit verity.toml policy config path.",
                },
                "options": {
                    "type": "object",
                    "description": "Action-specific policy options.",
                },
            },
        },
    },
    {
        "name": "verity_remediate_preview",
        "description": (
            "Read-only remediation preview: returns a unified diff plus "
            "patch_sha256 for the proposed change without mutating any file "
            "on disk. Applying the patch requires explicit user confirmation "
            "via 'verity fix --apply' or a licensed verity_remediate_apply."
        ),
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {
                    "type": "string",
                    "description": "Repository root directory for the preview.",
                },
                "path": {
                    "type": "string",
                    "description": "Target file to preview remediation for.",
                },
                "finding_id": {
                    "type": "string",
                    "description": "Optional finding identifier driving the preview.",
                },
                "options": {
                    "type": "object",
                    "description": "Optional preview-specific configuration.",
                },
            },
        },
    },
]

PRO_REMEDIATE_APPLY_TOOL_DEFINITION: dict[str, Any] = next(
    definition
    for definition in UNIFIED_TOOL_DEFINITIONS
    if definition["name"] == "verity_remediate_apply"
)

_DB_TOOL_NAMES = frozenset({"verity_database_guard", "verity_database_oracle"})

DB_PROFILE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    definition
    for definition in UNIFIED_TOOL_DEFINITIONS
    if definition["name"] in _DB_TOOL_NAMES
]

PROMPT_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_workspace_security",
        "description": (
            "Guided workflow that audits the workspace for exposed MCP "
            "servers, insecure tool contracts, and plaintext credentials."
        ),
        "arguments": [
            {
                "name": "repo_root",
                "description": "Workspace root to audit (defaults to cwd).",
                "required": False,
            }
        ],
    },
    {
        "name": "audit_mcp_configs",
        "description": (
            "Guided workflow that audits local MCP client configuration files "
            "for risky transports, secret leakage, and unapproved servers."
        ),
        "arguments": [
            {
                "name": "path",
                "description": "Directory or config path to audit.",
                "required": False,
            }
        ],
    },
]

_PROMPT_TEXTS: dict[str, str] = {
    "audit_workspace_security": (
        "Audit the MCP security posture of the workspace at {repo_root}. "
        "Start with verity_scan over the repository root, then call "
        "verity_policy_check to confirm the active policy. For any finding "
        "that requires a change, call verity_remediate_preview to obtain a "
        "unified diff and patch_sha256, and report the result to the user "
        "for explicit confirmation before any file is modified."
    ),
    "audit_mcp_configs": (
        "Inspect MCP client configuration files under {path} for insecure "
        "transports, plaintext secrets, and unpinned servers. Use verity_scan "
        "with the config path, summarise findings by severity, and propose "
        "remediations via verity_remediate_preview without writing to disk."
    ),
}


def get_prompt_messages(
    name: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Return the MCP ``prompts/get`` payload for ``name``, or ``None``."""
    template = _PROMPT_TEXTS.get(name)
    if template is None:
        return None
    args = arguments or {}
    if name == "audit_workspace_security":
        text = template.format(repo_root=str(args.get("repo_root") or "."))
    else:
        text = template.format(path=str(args.get("path") or "."))
    description = next(
        (
            prompt["description"]
            for prompt in PROMPT_DEFINITIONS
            if prompt["name"] == name
        ),
        "",
    )
    return {
        "description": description,
        "messages": [
            {"role": "user", "content": {"type": "text", "text": text}}
        ],
    }
