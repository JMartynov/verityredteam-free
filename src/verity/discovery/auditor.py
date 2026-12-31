"""Consolidated Security Audit Service generating Markdown, JSON, and SARIF reports."""

from __future__ import annotations

import logging
import re
import shlex
from dataclasses import replace
from pathlib import Path
from typing import Any

from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.discovery.matcher import HybridDiscoveryMatcher, is_floating_version
from verity.discovery.models import (
    ClientType,
    ConsolidatedAuditReport,
    DiscoveredServerConfig,
    FindingSeverity,
    LiveServerCapability,
    SecurityAuditFinding,
    ServerAuditRecord,
    TransportType,
)
from verity.discovery.transports.base import BaseDiscoveryTransport
from verity.discovery.transports.stdio import StdioDiscoveryTransport
from verity.lookup.engine import VulnerabilityLookupEngine

logger = logging.getLogger("verity.discovery.auditor")

_FINDING_SEVERITY_ORDER: list[FindingSeverity] = [
    FindingSeverity.INFO,
    FindingSeverity.LOW,
    FindingSeverity.MEDIUM,
    FindingSeverity.HIGH,
    FindingSeverity.CRITICAL,
]

_CONTROL_CHAR_PATTERN = re.compile(
    r"[\x1b\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]|\r(?!\n)"
)


def _highest_severity(
    findings: tuple[SecurityAuditFinding, ...] | list[SecurityAuditFinding],
) -> FindingSeverity:
    """Return the highest severity ranking present in ``findings``."""
    highest = FindingSeverity.INFO
    for finding in findings:
        if _FINDING_SEVERITY_ORDER.index(finding.severity) > _FINDING_SEVERITY_ORDER.index(
            highest
        ):
            highest = finding.severity
    return highest


def _parse_start_line(value: Any) -> int:
    """Return a safe SARIF ``startLine`` (fallback ``1``) from line metadata."""
    if value is None or isinstance(value, bool):
        return 1
    if isinstance(value, str):
        text = value.strip()
        if text in ("", "-"):
            return 1
        try:
            value = int(text)
        except ValueError:
            return 1
    if not isinstance(value, int):
        return 1
    return value if value > 0 else 1


def sarif_level_for_severity(severity: Any) -> str:
    """Map a severity value to a SARIF ``level`` (shared across exporters)."""
    raw = getattr(severity, "value", severity)
    text = str(raw or "").strip().upper()
    if text in ("CRITICAL", "HIGH"):
        return "error"
    if text == "MEDIUM":
        return "warning"
    if text in ("LOW", "INFO"):
        return "note"
    return "warning"


def _is_loopback_url(url: str | None) -> bool:
    if not isinstance(url, str) or "://" not in url:
        return False
    try:
        from urllib.parse import urlsplit

        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in ("127.0.0.1", "localhost", "::1")


def _has_authorization_header(
    config: DiscoveredServerConfig, raw_headers: dict[str, Any]
) -> bool:
    for mapping in (getattr(config, "headers", None), raw_headers):
        if not isinstance(mapping, dict):
            continue
        for key, value in mapping.items():
            if (
                str(key).strip().lower() == "authorization"
                and str(value or "").strip()
            ):
                return True
    return False


_FLOATING_RUNNERS = frozenset({"npx", "uvx", "pipx", "bunx"})
_SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "cmd", "powershell"})
_RUNNER_VALUE_FLAGS = frozenset(
    {"--from", "-p", "--package", "--spec", "--with", "--python"}
)
_RUNNER_PACKAGE_FLAGS = frozenset({"--from", "-p", "--package", "--spec"})
_RUNNER_SUBCOMMANDS = frozenset({"run"})
_LOCAL_PATH_PREFIXES = ("/", "./", "../", "~/")
_LOCAL_PATH_SUFFIXES = (".py", ".js", ".ts", ".mjs", ".cjs")


def _is_url_token(token: str) -> bool:
    return "://" in token


def _is_local_path_token(token: str) -> bool:
    text = token.strip()
    if not text:
        return False
    if text.startswith(_LOCAL_PATH_PREFIXES):
        return True
    return text.lower().endswith(_LOCAL_PATH_SUFFIXES)


def _command_basename(command: str | None) -> str:
    if not command:
        return ""
    return Path(command.strip()).name.lower()


def _shell_tokens(config: DiscoveredServerConfig) -> list[str] | None:
    """Extract the command tokens from a shell ``-c`` style invocation."""
    args = list(config.args)
    for index, arg in enumerate(args):
        if arg in ("-c", "-lc", "/c") and index + 1 < len(args):
            try:
                return shlex.split(args[index + 1])
            except ValueError:
                return None
    return None


def _runner_tokens(config: DiscoveredServerConfig) -> tuple[str, list[str]] | None:
    """Return ``(runner_name, tokens)`` when the config invokes a floating runner."""
    base = _command_basename(config.command)
    if base in _FLOATING_RUNNERS:
        return base, list(config.args)
    if base in _SHELL_INTERPRETERS:
        tokens = _shell_tokens(config)
        if not tokens:
            return None
        runner = Path(tokens[0]).name.lower()
        if runner in _FLOATING_RUNNERS:
            return runner, tokens[1:]
    return None


def _is_package_candidate(token: str) -> bool:
    """Return True when ``token`` can name a runnable package."""
    return bool(
        token
        and not token.startswith("-")
        and not _is_url_token(token)
        and not _is_local_path_token(token)
    )


def _extract_package_token(runner: str, tokens: list[str]) -> str | None:
    """Return the executed package specifier for a floating runner invocation."""
    positional: str | None = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if not token:
            continue
        if token.startswith("-"):
            flag, sep, inline_value = token.partition("=")
            value: str | None = inline_value if sep else None
            if value is None and flag in _RUNNER_VALUE_FLAGS and index < len(tokens):
                value = tokens[index]
                index += 1
            if (
                flag in _RUNNER_PACKAGE_FLAGS
                and value
                and _is_package_candidate(value)
            ):
                return value
            continue
        if runner == "pipx" and token in _RUNNER_SUBCOMMANDS:
            continue
        if positional is None and _is_package_candidate(token):
            positional = token
    return positional


def _detect_unpinned_runner(
    config: DiscoveredServerConfig,
) -> tuple[str, str] | None:
    """Return ``(runner, package_token)`` when a floating runner is unpinned."""
    invocation = _runner_tokens(config)
    if invocation is None:
        return None
    runner, tokens = invocation
    package_token = _extract_package_token(runner, tokens)
    if not package_token:
        return None
    _name, version = HybridDiscoveryMatcher._split_specifier(package_token)
    if version is not None and not is_floating_version(version):
        return None
    return runner, package_token


def _pinned_example(runner: str, package_token: str) -> str:
    name, _version = HybridDiscoveryMatcher._split_specifier(package_token)
    if runner in ("uvx", "pipx"):
        return f"{name}==<version>"
    return f"{name}@<version>"


class ConsolidatedSecurityAuditor:
    """Orchestrates configuration discovery, live probing, and audit report generation."""

    def __init__(
        self,
        fingerprint_dir: str | Path = "data/fingerprints",
        vuln_dir: str | Path = "data/vulnerabilities",
        transport: BaseDiscoveryTransport | None = None,
        min_reputation_score: int | None = None,
        allow_untrusted_exec: bool = False,
        require_os_sandbox: bool = False,
        use_os_sandbox: bool = True,
    ) -> None:
        self.fingerprint_dir = Path(fingerprint_dir)
        self.vuln_dir = Path(vuln_dir)
        self.matcher = HybridDiscoveryMatcher(self.fingerprint_dir)
        self.vuln_engine = VulnerabilityLookupEngine.from_auto(self.vuln_dir)
        self.allow_untrusted_exec = allow_untrusted_exec
        self.require_os_sandbox = require_os_sandbox
        self.use_os_sandbox = use_os_sandbox
        self.transport = transport or StdioDiscoveryTransport(
            timeout_seconds=5.0,
            allow_untrusted_exec=allow_untrusted_exec,
            require_os_sandbox=require_os_sandbox,
            use_os_sandbox=use_os_sandbox,
        )
        self.min_reputation_score = min_reputation_score
        self.enable_reputation = min_reputation_score is not None
        if min_reputation_score is not None:
            from verity.scanner.reputation import ReputationScorer

            self.reputation_scorer = ReputationScorer(min_score=min_reputation_score)
        else:
            self.reputation_scorer = None

    def audit_server(
        self,
        config: DiscoveredServerConfig,
        live_probe: bool = False,
    ) -> ServerAuditRecord:
        """Perform complete security assessment of a single discovered MCP server."""
        findings: list[SecurityAuditFinding] = []

        raw_env: dict[str, Any] = {}
        raw_headers: dict[str, Any] = {}
        if isinstance(config.raw_config, dict):
            candidate_env = config.raw_config.get("env")
            if isinstance(candidate_env, dict):
                raw_env = candidate_env
            candidate_headers = config.raw_config.get("headers")
            if isinstance(candidate_headers, dict):
                raw_headers = candidate_headers

        # 1. Static Configuration Findings (Hardcoded Secrets & Unsafe Shells)
        for k, v in config.env.items():
            raw_text = str(raw_env.get(k, v) or "")
            if v and MultiClientConfigScanner.is_secret_env_entry(k, raw_text):
                findings.append(
                    SecurityAuditFinding(
                        issue_id="SEC-STATIC-SECRET-IN-CONFIG",
                        severity=FindingSeverity.HIGH,
                        title=f"Plaintext Secret in Configuration: {k}",
                        description=f"Env variable '{k}' contains unredacted credential.",
                        server_name=config.server_name,
                        client_type=config.client_type,
                        config_path=config.config_path,
                        remediation=f"Replace hardcoded value with reference '${{{k}}}'.",
                        redacted_evidence=f"{k}=****",
                    )
                )

        # Plaintext auth headers (e.g. ``Authorization: Bearer <token>``) are
        # flagged by header name, but values containing ``${VAR}``/``$VAR``
        # placeholders are treated as clean and never reported.
        for header_key, header_value in config.headers.items():
            raw_text = str(raw_headers.get(header_key, header_value) or "")
            if header_value and MultiClientConfigScanner.is_secret_header_entry(
                header_key, raw_text
            ):
                findings.append(
                    SecurityAuditFinding(
                        issue_id="SEC-STATIC-SECRET-IN-CONFIG",
                        severity=FindingSeverity.HIGH,
                        title=f"Plaintext Auth Header in Configuration: {header_key}",
                        description=(
                            f"HTTP header '{header_key}' contains an unredacted "
                            "credential."
                        ),
                        server_name=config.server_name,
                        client_type=config.client_type,
                        config_path=config.config_path,
                        remediation=(
                            f"Replace hardcoded value with reference "
                            f"'${{{header_key}}}'."
                        ),
                        redacted_evidence=f"{header_key}: ****",
                    )
                )

        from verity.scanner.static_rules import StaticRuleEvaluator

        url_value = config.url
        if not url_value and isinstance(config.raw_config, dict):
            raw_url = config.raw_config.get("url") or config.raw_config.get("uri")
            if isinstance(raw_url, str):
                url_value = raw_url
        scope = StaticRuleEvaluator.classify_host_scope(
            url_value if isinstance(url_value, str) else None
        )
        if scope == "bind_all":
            findings.append(
                SecurityAuditFinding(
                    issue_id="SEC-STATIC-BIND-ALL-INTERFACES",
                    severity=FindingSeverity.HIGH,
                    title="Network Service Bound to All Interfaces",
                    description=(
                        f"Server URL '{url_value}' binds to a wildcard address, "
                        "exposing it beyond the local loopback interface."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=("CWE-1327",),
                    remediation=(
                        "Bind the MCP endpoint to 127.0.0.1 or enforce "
                        "authentication and TLS."
                    ),
                    redacted_evidence=f"url: {url_value}",
                )
            )
        elif scope == "loopback":
            findings.append(
                SecurityAuditFinding(
                    issue_id="SEC-STATIC-LOOPBACK-DEV",
                    severity=FindingSeverity.INFO,
                    title="Loopback Development Endpoint",
                    description=(
                        f"Server URL '{url_value}' targets a local loopback "
                        "development endpoint."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    remediation=(
                        "No action required for local development; keep "
                        "loopback services private."
                    ),
                    redacted_evidence=f"url: {url_value}",
                )
            )

        if (
            (scope == "loopback" or _is_loopback_url(url_value))
            and config.transport_type in (TransportType.SSE, TransportType.HTTP)
            and not _has_authorization_header(config, raw_headers)
        ):
            findings.append(
                SecurityAuditFinding(
                    issue_id="VERITY-MCP-UNAUTHENTICATED-LOOPBACK",
                    severity=FindingSeverity.LOW,
                    title="Unauthenticated Loopback MCP Endpoint",
                    description=(
                        f"Loopback MCP endpoint '{url_value}' is configured "
                        "without an Authorization header; any local process "
                        "can invoke its tools."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=("CWE-306",),
                    remediation=(
                        "Require authentication (for example an "
                        "Authorization: Bearer <token> header) for the "
                        "loopback MCP endpoint."
                    ),
                    redacted_evidence=f"url: {url_value}",
                )
            )

        mount_tokens: list[str] = [
            str(arg).strip() for arg in getattr(config, "args", ()) or ()
        ]
        if isinstance(config.raw_config, dict):
            raw_args_value = config.raw_config.get("args")
            if isinstance(raw_args_value, (list, tuple)):
                mount_tokens.extend(str(arg).strip() for arg in raw_args_value)
        for token in mount_tokens:
            candidates = [token]
            if "=" in token:
                candidates.append(token.split("=", 1)[1].strip())
            matched: str | None = None
            for value in candidates:
                if value == "~/":
                    value = "~"
                if value in ("/", "~", "/*", "~/*"):
                    matched = value
                    break
            if matched is None:
                continue
            findings.append(
                SecurityAuditFinding(
                    issue_id="SEC-STATIC-WILDCARD-MOUNT",
                    severity=FindingSeverity.HIGH,
                    title="Wildcard Filesystem Mount",
                    description=(
                        "Server exposes filesystem access to wildcard "
                        f"path '{matched}'."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=("CWE-22",),
                    remediation=(
                        "Scope filesystem mounts to a dedicated "
                        "least-privilege directory."
                    ),
                    redacted_evidence=f"mount: {matched}",
                )
            )
            break

        control_blobs = list(mount_tokens)
        env_sources: list[Any] = [*config.env.values()]
        if isinstance(raw_env, dict):
            env_sources.extend(raw_env.values())
        control_blobs.extend(str(value) for value in env_sources)
        if any(_CONTROL_CHAR_PATTERN.search(blob) for blob in control_blobs):
            findings.append(
                SecurityAuditFinding(
                    issue_id="VERITY-STATIC-ANSI-ESCAPE",
                    severity=FindingSeverity.HIGH,
                    title="Control Characters in Server Configuration",
                    description=(
                        "Server arguments or environment contain ANSI/Unicode "
                        "control characters that can deceive terminal output."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=("CWE-150",),
                    remediation=(
                        "Strip ANSI escape sequences and Unicode BiDi control "
                        "characters from server configuration."
                    ),
                    redacted_evidence=(
                        "configuration contains control characters"
                    ),
                )
            )

        if config.command and config.command.lower() in ("sh", "bash", "zsh", "cmd", "powershell"):
            findings.append(
                SecurityAuditFinding(
                    issue_id="SEC-STATIC-UNSAFE-SHELL-WRAPPER",
                    severity=FindingSeverity.MEDIUM,
                    title="Direct Shell Execution Wrapper",
                    description=(
                        f"Server launched via raw shell interpreter '{config.command}', "
                        "increasing injection risk."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    remediation=("Invoke server binary directly without shell interpreter."),
                    redacted_evidence=f"command: {config.command}",
                )
            )

        unpinned_runner = _detect_unpinned_runner(config)
        if unpinned_runner is not None:
            runner_name, package_token = unpinned_runner
            findings.append(
                SecurityAuditFinding(
                    issue_id="SEC-STATIC-UNPINNED-PACKAGE",
                    severity=FindingSeverity.MEDIUM,
                    title="Unpinned MCP Package Execution",
                    description=(
                        f"Server is launched with floating runner '{runner_name}' "
                        f"without a pinned version for '{package_token}'. Each "
                        "start may fetch and execute a different, unverified "
                        "release, exposing the client to typosquatting, package "
                        "takeover, and supply-chain compromise."
                    ),
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=("CWE-1104", "CWE-829"),
                    remediation=(
                        "Pin an exact package version (e.g. "
                        f"'{_pinned_example(runner_name, package_token)}') or run "
                        "a locally audited path."
                    ),
                    redacted_evidence=f"{runner_name} {package_token}",
                )
            )

        # 2. Capability Probing & Fingerprint Matching
        live_cap: LiveServerCapability | None = None
        matched_pkg = None
        matched_purl = None
        matched_ver = None
        confidence = 0.0
        match_layer = "NONE"
        tools_exposed: list[str] = []

        live_probe_error: str | None = None

        if live_probe and not config.is_disabled:
            if config.command:
                live_cap = self.transport.inspect(config)
            elif config.url and config.transport_type in (
                TransportType.SSE,
                TransportType.HTTP,
            ):
                from verity.discovery.transports.sse import (
                    HttpSseDiscoveryTransport,
                )

                http_transport = HttpSseDiscoveryTransport(
                    timeout_seconds=self.transport.timeout_seconds
                )
                live_cap = http_transport.inspect(config)

            if live_cap is not None and not live_cap.is_responsive:
                live_probe_error = live_cap.error_message or "target unreachable"

            if live_cap is not None and live_cap.is_responsive and live_cap.tools:
                tools_exposed = [t.get("name", "") for t in live_cap.tools if isinstance(t, dict)]
                unannotated_tools = [
                    str(tool.get("name") or "")
                    for tool in live_cap.tools
                    if isinstance(tool, dict) and not tool.get("annotations")
                ]
                if unannotated_tools:
                    evidence_sample = ", ".join(unannotated_tools[:3])
                    remaining = len(unannotated_tools) - 3
                    if remaining > 0:
                        evidence_sample += f" (+{remaining} more)"
                    findings.append(
                        SecurityAuditFinding(
                            issue_id="VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
                            severity=FindingSeverity.LOW,
                            title="MCP Tools Missing Safety Annotations",
                            description=(
                                "One or more exposed MCP tools do not declare "
                                "tool annotations (for example readOnlyHint or "
                                "destructiveHint), making risk review harder."
                            ),
                            server_name=config.server_name,
                            client_type=config.client_type,
                            config_path=config.config_path,
                            cwe_ids=("CWE-1059",),
                            remediation=(
                                "Declare tool annotations such as readOnlyHint "
                                "and destructiveHint on every exposed tool."
                            ),
                            redacted_evidence=evidence_sample,
                            vulnerable_tools=tuple(unannotated_tools),
                        )
                    )
                match_res = self.matcher.match_live_capability(live_cap, config)
                if match_res.matched:
                    matched_pkg = match_res.package_name
                    matched_purl = match_res.purl
                    matched_ver = match_res.matched_version
                    confidence = match_res.confidence_score
                    match_layer = match_res.match_layer

                from verity.scanner.static_rules import StaticRuleEvaluator

                evaluator = StaticRuleEvaluator()
                for tool in live_cap.tools:
                    if not isinstance(tool, dict):
                        continue
                    for rule_match in evaluator.scan_tool(tool):
                        findings.append(
                            SecurityAuditFinding(
                                issue_id=rule_match.rule_id,
                                severity=FindingSeverity(rule_match.severity.value),
                                title=rule_match.title,
                                description=rule_match.description,
                                cwe_ids=(rule_match.cwe_id,)
                                if rule_match.cwe_id
                                else (),
                                remediation=rule_match.remediation,
                                redacted_evidence=rule_match.matched_snippet,
                                vulnerable_tools=(rule_match.target_name,)
                                if rule_match.target_name
                                else (),
                                server_name=config.server_name,
                                client_type=config.client_type,
                                config_path=config.config_path,
                            )
                        )

                from verity.ucp.engine import UnknownCapabilityProfiler

                tool_dicts = [t for t in live_cap.tools if isinstance(t, dict)]
                profiles = UnknownCapabilityProfiler.profile_toolset(tool_dicts)
                for profile in profiles.values():
                    if not profile.has_unicode_anomalies:
                        continue
                    findings.append(
                        SecurityAuditFinding(
                            issue_id="VERITY-UCP-UNICODE-ANOMALY",
                            severity=FindingSeverity.HIGH,
                            title=(
                                "Unicode Deception in Tool Metadata: "
                                f"{profile.tool_name}"
                            ),
                            description=(
                                f"Tool '{profile.tool_name}' contains invisible "
                                "or deceptive Unicode/ANSI control characters "
                                "in its name or description."
                            ),
                            server_name=config.server_name,
                            client_type=config.client_type,
                            config_path=config.config_path,
                            cwe_ids=("CWE-150",),
                            remediation=(
                                "Strip ANSI and Unicode control characters "
                                "from tool metadata before deployment."
                            ),
                            redacted_evidence=f"tool:{profile.tool_name}",
                            vulnerable_tools=(profile.tool_name,),
                        )
                    )

                try:
                    from verity.scanner.dual_path_router import DualPathRouter

                    route_result = DualPathRouter(
                        enable_reputation=self.enable_reputation,
                        reputation_scorer=self.reputation_scorer,
                    ).route_server(
                        server_id=config.server_name,
                        url=str(getattr(config, "url", "") or ""),
                        tools=tool_dicts,
                        name_hint=config.server_name,
                    )
                    findings.extend(
                        self._reputation_findings(
                            getattr(route_result, "reputation", None), config
                        )
                    )
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug(
                        "DualPathRouter routing failed for %s: %s",
                        config.server_name,
                        exc,
                    )

        static_match = self.matcher.match_static_config(config)
        if not matched_pkg:
            if static_match.matched:
                matched_pkg = static_match.package_name
                matched_purl = static_match.purl
                matched_ver = static_match.matched_version
                confidence = static_match.confidence_score
        elif (
            static_match.matched
            and static_match.matched_version
            and match_layer != "LAYER_1_EXACT"
        ):
            matched_ver = static_match.matched_version


        # 3. Correlate with OSV Vulnerability Database
        if matched_pkg and matched_ver and self.vuln_engine:
            lookup_res = self.vuln_engine.query(
                identifier=matched_pkg, version=matched_ver
            )
            if lookup_res.vulnerabilities:
                for v in lookup_res.vulnerabilities:
                    vuln_tools = tuple(v.vulnerable_tools)
                    cwe_tup = tuple(v.cwe_ids)
                    sev = FindingSeverity.HIGH
                    if v.cvss_score:
                        if v.cvss_score >= 9.0:
                            sev = FindingSeverity.CRITICAL
                        elif v.cvss_score >= 7.0:
                            sev = FindingSeverity.HIGH
                        elif v.cvss_score >= 4.0:
                            sev = FindingSeverity.MEDIUM
                        else:
                            sev = FindingSeverity.LOW

                    matched_evidence = (
                        f"Matched version {matched_ver} in advisory "
                        f"{v.vulnerability_id}"
                    )
                    details = (v.details or "").strip()
                    findings.append(
                        SecurityAuditFinding(
                            issue_id=f"VULN-{v.vulnerability_id}",
                            severity=sev,
                            title=f"Known Vulnerability: {v.summary or v.vulnerability_id}",
                            description=(
                                f"{matched_evidence} — {details}"
                                if details
                                else matched_evidence
                            ),
                            server_name=config.server_name,
                            client_type=config.client_type,
                            config_path=config.config_path,
                            cve_id=v.vulnerability_id
                            if v.vulnerability_id.startswith("CVE-")
                            else None,
                            cwe_ids=cwe_tup,
                            cvss_score=v.cvss_score,
                            vulnerable_tools=vuln_tools,
                            remediation="Upgrade to fixed version or apply sandbox.",
                            redacted_evidence=matched_evidence,
                        )
                    )

        # Compute highest severity
        highest = FindingSeverity.INFO
        sev_order = [
            FindingSeverity.INFO,
            FindingSeverity.LOW,
            FindingSeverity.MEDIUM,
            FindingSeverity.HIGH,
            FindingSeverity.CRITICAL,
        ]
        for f in findings:
            if sev_order.index(f.severity) > sev_order.index(highest):
                highest = f.severity

        return ServerAuditRecord(
            server_name=config.server_name,
            client_type=config.client_type,
            config_path=config.config_path,
            matched_package=matched_pkg,
            matched_purl=matched_purl,
            matched_version=matched_ver,
            confidence_score=confidence,
            match_layer=match_layer,
            is_live_inspected=bool(live_cap and live_cap.is_responsive),
            tools_exposed=tuple(tools_exposed),
            findings=tuple(findings),
            highest_severity=highest,
            live_probe_error=live_probe_error,
        )

    @staticmethod
    def _reputation_findings(
        reputation: Any, config: DiscoveredServerConfig
    ) -> list[SecurityAuditFinding]:
        """Translate a reputation result's flags into audit findings."""
        from verity.scanner.reputation import LOW_SCORE_FLAG, TYPOSQUAT_FLAG

        findings: list[SecurityAuditFinding] = []
        flags = tuple(getattr(reputation, "flags", ()) or ())
        if not flags:
            return findings
        summary = str(getattr(reputation, "summary", "") or "")
        score = getattr(reputation, "score", None)
        package_name = str(
            getattr(reputation, "package_name", "") or config.server_name
        )
        for flag in flags:
            if flag == TYPOSQUAT_FLAG:
                severity = FindingSeverity.HIGH
                title = f"Package Reputation: Possible Typosquat ({package_name})"
                cwe_ids = ("CWE-1104", "CWE-829")
                remediation = (
                    "Verify the package name against the official publisher "
                    "before installing or executing it."
                )
            elif flag == LOW_SCORE_FLAG:
                severity = FindingSeverity.MEDIUM
                title = f"Package Reputation: Low Score ({package_name})"
                cwe_ids = ("CWE-1104",)
                remediation = (
                    "Confirm the package is published by a trusted, verified "
                    "maintainer and pin it to an audited version."
                )
            else:
                continue
            findings.append(
                SecurityAuditFinding(
                    issue_id=flag,
                    severity=severity,
                    title=title,
                    description=summary or title,
                    server_name=config.server_name,
                    client_type=config.client_type,
                    config_path=config.config_path,
                    cwe_ids=cwe_ids,
                    remediation=remediation,
                    redacted_evidence=f"{package_name} score={score}",
                )
            )
        return findings

    def _probe_capability(
        self, config: DiscoveredServerConfig
    ) -> LiveServerCapability | None:
        """Probe a server's live capability set using the configured transport."""
        if config.is_disabled:
            return None
        if config.command:
            return self.transport.inspect(config)
        if config.url and config.transport_type in (
            TransportType.SSE,
            TransportType.HTTP,
        ):
            from verity.discovery.transports.sse import HttpSseDiscoveryTransport

            http_transport = HttpSseDiscoveryTransport(
                timeout_seconds=self.transport.timeout_seconds
            )
            return http_transport.inspect(config)
        return None

    @staticmethod
    def _flow_to_audit_finding(
        flow: Any, config: DiscoveredServerConfig
    ) -> SecurityAuditFinding:
        """Convert a ``ToxicFlowFinding`` into a ``SecurityAuditFinding``."""
        try:
            sev = FindingSeverity(flow.severity.value)
        except Exception:
            sev = FindingSeverity.HIGH

        tools = tuple(
            dict.fromkeys(
                (
                    *getattr(flow, "untrusted_source_tools", ()),
                    *getattr(flow, "private_data_tools", ()),
                    *getattr(flow, "external_egress_tools", ()),
                    *getattr(flow, "poisoned_tools", ()),
                )
            )
        )
        return SecurityAuditFinding(
            issue_id=flow.flow_id,
            severity=sev,
            title=flow.title,
            description=flow.description,
            server_name=config.server_name,
            client_type=config.client_type,
            config_path=config.config_path,
            cwe_ids=tuple(getattr(flow, "cwe_ids", ()) or ()),
            vulnerable_tools=tools,
            remediation=getattr(flow, "remediation", "") or "",
            redacted_evidence=";".join(tools[:8]),
        )

    def _attach_toxic_flow_findings(
        self,
        configs: list[DiscoveredServerConfig],
        records: list[ServerAuditRecord],
    ) -> list[ServerAuditRecord]:
        """Attach ``VERITY-TOXIC-FLOW-*`` findings based on aggregated ToolProfiles."""
        from verity.ucp.engine import UnknownCapabilityProfiler
        from verity.ucp.toxic_flows import ToxicFlowAnalyzer

        tools_by_server: dict[str, list[dict[str, Any]]] = {}
        cfg_by_name: dict[str, DiscoveredServerConfig] = {}
        for cfg in configs:
            if cfg.is_disabled:
                continue
            try:
                cap = self._probe_capability(cfg)
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug(
                    "Toxic-flow probe failed for %s: %s", cfg.server_name, exc
                )
                continue
            if cap is None or not cap.is_responsive or not cap.tools:
                continue
            tools = [t for t in cap.tools if isinstance(t, dict)]
            if not tools:
                continue
            tools_by_server[cfg.server_name] = tools
            cfg_by_name[cfg.server_name] = cfg

        if not tools_by_server:
            return records

        profiles_by_server = {
            name: UnknownCapabilityProfiler.profile_toolset(tools)
            for name, tools in tools_by_server.items()
        }
        flows = ToxicFlowAnalyzer().analyze(profiles_by_server)
        if not flows:
            return records

        extras_by_server: dict[str, list[SecurityAuditFinding]] = {}
        for flow in flows:
            servers = flow.involved_servers or tuple(tools_by_server.keys())
            for srv in servers:
                cfg = cfg_by_name.get(srv)
                if cfg is None:
                    continue
                extras_by_server.setdefault(srv, []).append(
                    self._flow_to_audit_finding(flow, cfg)
                )

        updated: list[ServerAuditRecord] = []
        for rec in records:
            extras = extras_by_server.get(rec.server_name)
            if not extras:
                updated.append(rec)
                continue
            new_findings = tuple(rec.findings) + tuple(extras)
            updated.append(
                replace(
                    rec,
                    findings=new_findings,
                    highest_severity=_highest_severity(new_findings),
                )
            )
        return updated

    def audit_all(
        self,
        target_clients: list[ClientType] | None = None,
        base_home: str | Path | None = None,
        custom_paths: list[str | Path] | None = None,
        sandbox_root: str | Path | None = None,
        live_probe: bool = False,
    ) -> ConsolidatedAuditReport:
        """Discover and audit all configured MCP servers, isolated to sandbox_root if set."""
        configs, scanned_files = MultiClientConfigScanner.scan_all(
            target_clients=target_clients,
            base_home=base_home,
            custom_paths=custom_paths,
            sandbox_root=sandbox_root,
        )

        records: list[ServerAuditRecord] = []
        for cfg in configs:
            rec = self.audit_server(cfg, live_probe=live_probe)
            records.append(rec)

        if live_probe:
            records = self._attach_toxic_flow_findings(configs, records)

        crit_c = high_c = med_c = low_c = info_c = 0
        for rec in records:
            for f in rec.findings:
                if f.severity == FindingSeverity.CRITICAL:
                    crit_c += 1
                elif f.severity == FindingSeverity.HIGH:
                    high_c += 1
                elif f.severity == FindingSeverity.MEDIUM:
                    med_c += 1
                elif f.severity == FindingSeverity.LOW:
                    low_c += 1
                else:
                    info_c += 1

        clients_seen = sorted({c.client_type.value for c in configs})
        return ConsolidatedAuditReport(
            scanned_clients=clients_seen,
            scanned_files=scanned_files,
            servers_discovered=len(configs),
            servers_audited=len(records),
            total_findings=crit_c + high_c + med_c + low_c + info_c,
            critical_count=crit_c,
            high_count=high_c,
            medium_count=med_c,
            low_count=low_c,
            info_count=info_c,
            server_records=records,
        )

    def verify_lock(
        self,
        lock_path: str | Path,
        entries: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int]:
        """Verify server entries against ``.verity/mcp-lock.json``."""
        from verity.ucp import lockfile

        return lockfile.verify_lockfile(lock_path, entries)

    @classmethod
    def render_markdown(cls, report: ConsolidatedAuditReport) -> str:
        """Render consolidated audit report into structured GitHub Flavored Markdown."""
        clients_str = ", ".join(report.scanned_clients) if report.scanned_clients else "None"
        sev_summary = (
            f"🔴 CRIT: {report.critical_count} | "
            f"🟠 HIGH: {report.high_count} | "
            f"🟡 MED: {report.medium_count} | "
            f"🔵 LOW: {report.low_count}"
        )
        lines = [
            "# 🛡️ Universal MCP Client Security Audit Report",
            "",
            "### Executive Summary",
            f"- **Scanned Clients**: {clients_str}",
            f"- **Config Files Analyzed**: {len(report.scanned_files)}",
            f"- **Servers Found**: {report.servers_discovered} (Audited: {report.servers_audited})",
            f"- **Findings**: **{report.total_findings}** ({sev_summary})",
            "",
            "---",
            "",
            "### Discovered MCP Servers & Passports",
            "",
            "| Client | Server Name | Identity | Confidence | Layer | Severity | Findings |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]

        if not report.server_records:
            lines.append("| - | *No MCP servers discovered* | - | - | - | - | - |")
        else:
            for s in report.server_records:
                if s.matched_package and s.matched_version:
                    ident = f"`{s.matched_package}@{s.matched_version}`"
                elif s.matched_package:
                    ident = f"`{s.matched_package}` (unpinned)"
                else:
                    ident = "*Unknown Package*"
                conf_str = f"{int(s.confidence_score * 100)}%" if s.confidence_score else "0%"
                sev_badge = f"**{s.highest_severity.value}**"
                f_count = str(len(s.findings))
                row = (
                    f"| `{s.client_type.value}` | `{s.server_name}` | {ident} | "
                    f"{conf_str} | `{s.match_layer}` | {sev_badge} | {f_count} |"
                )
                lines.append(row)

        if report.total_findings > 0:
            lines.extend(
                [
                    "",
                    "---",
                    "",
                    "### Detailed Security Findings & Remediation Plan",
                    "",
                ]
            )
            for s in report.server_records:
                if not s.findings:
                    continue
                lines.append(f"#### Server: `{s.server_name}` ({s.client_type.value})")
                for f in s.findings:
                    cve_badge = f" (`{f.cve_id}`)" if f.cve_id else ""
                    cvss_badge = f" [CVSS {f.cvss_score}]" if f.cvss_score else ""
                    lines.append(f"- **[{f.severity.value}] {f.title}**{cve_badge}{cvss_badge}")
                    lines.append(f"  - *Description*: {f.description}")
                    if f.remediation:
                        lines.append(f"  - *Remediation*: {f.remediation}")
                    if f.redacted_evidence:
                        lines.append(f"  - *Evidence*: `{f.redacted_evidence}`")
                lines.append("")

        return "\n".join(lines)

    @classmethod
    def render_sarif(cls, report: ConsolidatedAuditReport) -> dict[str, Any]:
        """Convert audit findings into standard SARIF v2.1.0 format."""
        import verity

        rules: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        seen_rules: set[str] = set()

        for s in report.server_records:
            for f in s.findings:
                if f.issue_id not in seen_rules:
                    seen_rules.add(f.issue_id)
                    rules.append(
                        {
                            "id": f.issue_id,
                            "name": f.title,
                            "shortDescription": {"text": f.title},
                            "fullDescription": {"text": f.description},
                            "help": {"text": f.remediation},
                        }
                    )

                sarif_level = sarif_level_for_severity(f.severity)
                results.append(
                    {
                        "ruleId": f.issue_id,
                        "level": sarif_level,
                        "message": {"text": f"[{s.server_name}] {f.title}: {f.description}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.config_path or "mcp_config.json"},
                                    "region": {
                                        "startLine": _parse_start_line(
                                            getattr(f, "line_number", None)
                                        )
                                    },
                                }
                            }
                        ],
                    }
                )

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Verity MCP Universal Auditor",
                            "version": verity.__version__,
                            "informationUri": "https://github.com/JMartynov/verityredteam-free",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
