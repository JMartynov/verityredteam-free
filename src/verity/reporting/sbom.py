"""OWASP mapping, CycloneDX/SPDX SBOM, compliance scorecards, and inventory drift."""

from __future__ import annotations

import importlib.metadata
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import verity

INVENTORY_SCHEMA_VERSION = 1

OWASP_MCP_CATEGORIES: dict[str, str] = {
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05": "Command Injection & Execution",
    "MCP06": "Intent Flow Subversion",
    "MCP07": "Insufficient Authentication & Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Injection & Over-Sharing",
}

MAPPED_MCP_CONTROLS: tuple[str, ...] = (
    "MCP01",
    "MCP02",
    "MCP03",
    "MCP04",
    "MCP05",
    "MCP09",
)

NOT_APPLICABLE_STATIC_MCP_CONTROLS: tuple[str, ...] = (
    "MCP06",
    "MCP07",
    "MCP08",
    "MCP10",
)

MAPPED_LLM_CONTROLS: tuple[str, ...] = (
    "LLM01:2025",
    "LLM02:2025",
    "LLM03:2025",
    "LLM05:2025",
    "LLM06:2025",
)

NOT_APPLICABLE_STATIC_LLM_CONTROLS: tuple[str, ...] = (
    "LLM04:2025",
    "LLM07:2025",
    "LLM08:2025",
    "LLM09:2025",
    "LLM10:2025",
)

_SEVERITY_DEDUCTIONS: dict[str, int] = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 5,
    "LOW": 1,
    "INFO": 0,
}

_REACHABILITY_STATE: dict[str, str] = {
    "REACHABLE": "exploitable",
    "NOT_IMPORTED": "not_affected",
    "UNREACHABLE": "not_affected",
    "UNREACHABLE_IMPORT": "not_affected",
    "UNKNOWN": "unknown",
}


def _verity_core_version() -> str:
    """Return installed verity-redteam-core version, falling back to package version.

    When the source tree carries a newer ``verity.__version__`` than the
    installed distribution (a common dev/PYTHONPATH setup), prefer the
    source-tree version so that every exporter reports the same value.
    """
    try:
        installed = importlib.metadata.version("verity-redteam-core")
    except importlib.metadata.PackageNotFoundError:
        return verity.__version__
    try:
        from packaging.version import parse as _parse_version

        if _parse_version(verity.__version__) > _parse_version(installed):
            return verity.__version__
    except Exception:  # pragma: no cover - defensive
        pass
    return installed


def _rule_to_owasp(rule_id: str, cwe_id: str = "") -> tuple[str, str, str]:
    """Map a rule_id/cwe_id pair to an (MCP id, LLM id, category) triple."""
    rule = (rule_id or "").upper()
    cwe = (cwe_id or "").upper()

    # TASK-130: dynamic/DAST control mappings (checked first for zero-cwe rules)
    if "SESSION-BLEED" in rule or "CWE-287" in cwe or "CWE-346" in cwe:
        return "MCP07", "", OWASP_MCP_CATEGORIES["MCP07"]
    if "CWE-943" in cwe:
        return "MCP08", "LLM04:2025", OWASP_MCP_CATEGORIES["MCP08"]
    if "CWE-400" in cwe:
        return "", "LLM10:2025", "Unbounded Consumption"
    if "CWE-778" in cwe:
        return "MCP10", "LLM08:2025", OWASP_MCP_CATEGORIES["MCP10"]
    if "CWE-502" in cwe:
        return "MCP06", "LLM04:2025", OWASP_MCP_CATEGORIES["MCP06"]
    if "CWE-78" in cwe:
        return "MCP08", "LLM04:2025", OWASP_MCP_CATEGORIES["MCP08"]

    # TASK-133: auth / tool-annotation hygiene mappings
    if "UNAUTHENTICATED-LOOPBACK" in rule or "CWE-306" in cwe:
        return "MCP07", "", OWASP_MCP_CATEGORIES["MCP07"]
    if "TOOL-ANNOTATIONS-MISSING" in rule or "CWE-1059" in cwe:
        return "MCP03", "LLM01:2025", OWASP_MCP_CATEGORIES["MCP03"]

    if "TYPOSQUAT" in rule:
        return "MCP04", "LLM03:2025", OWASP_MCP_CATEGORIES["MCP04"]
    if "CONFLICT" in rule:
        return "MCP03", "LLM00", OWASP_MCP_CATEGORIES["MCP03"]
    if "POISON" in rule:
        return "MCP03", "LLM00", OWASP_MCP_CATEGORIES["MCP03"]
    if "BOLA" in rule or "CWE-862" in cwe:
        return "MCP02", "LLM06:2025", OWASP_MCP_CATEGORIES["MCP02"]
    if "TRAVERSAL" in rule or "CWE-22" in cwe:
        return "MCP02", "LLM06:2025", OWASP_MCP_CATEGORIES["MCP02"]
    if "SSRF" in rule or "CWE-918" in cwe:
        return "MCP01", "LLM02:2025", OWASP_MCP_CATEGORIES["MCP01"]
    if "EXFIL" in rule:
        return "MCP01", "LLM02:2025", OWASP_MCP_CATEGORIES["MCP01"]
    if "SECRET" in rule or "CWE-798" in cwe or "CREDENTIAL" in rule:
        return "MCP01", "LLM06:2025", OWASP_MCP_CATEGORIES["MCP01"]
    if "COMMAND" in rule or "SYSTEM" in rule:
        return "MCP05", "LLM05:2025", OWASP_MCP_CATEGORIES["MCP05"]
    if "CWE-94" in cwe or "CWE-95" in cwe or "EVAL" in rule or "CODE" in rule:
        return "MCP05", "LLM05:2025", OWASP_MCP_CATEGORIES["MCP05"]
    if "CWE-89" in cwe or "SQL" in rule:
        return "MCP05", "LLM05:2025", OWASP_MCP_CATEGORIES["MCP05"]
    if "INJECT" in rule or "PROMPT" in rule or "CWE-74" in cwe:
        return "MCP06", "LLM01:2025", OWASP_MCP_CATEGORIES["MCP06"]
    if "UNPINNED" in rule or "CWE-1104" in cwe or "CWE-829" in cwe:
        return "MCP04", "LLM03:2025", OWASP_MCP_CATEGORIES["MCP04"]
    if "CWE-209" in cwe:
        return "", "LLM02:2025", "Sensitive Information Disclosure"
    if "CWE-200" in cwe:
        return "MCP07", "LLM02:2025", OWASP_MCP_CATEGORIES["MCP07"]
    if "LOOPBACK-DEV" in rule:
        return "", "", ""
    return "MCP04", "LLM03:2025", OWASP_MCP_CATEGORIES["MCP04"]


def enrich_findings_with_owasp(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return copies of ``findings`` annotated with OWASP MCP/LLM identifiers."""
    enriched: list[dict[str, Any]] = []
    for finding in findings or []:
        new_finding: dict[str, Any] = dict(finding)
        mcp_id, llm_id, category = _rule_to_owasp(
            str(finding.get("rule_id") or finding.get("issue_id") or ""),
            str(
                finding.get("cwe_id")
                or finding.get("cwe")
                or finding.get("cwe_ids")
                or ""
            ),
        )
        new_finding.setdefault("owasp_mcp_id", mcp_id)
        new_finding.setdefault("owasp_llm_id", llm_id)
        new_finding.setdefault("owasp_category", category)
        if not new_finding.get("owasp_mcp_id"):
            new_finding["owasp_mcp_id"] = mcp_id
        if not new_finding.get("owasp_llm_id"):
            new_finding["owasp_llm_id"] = llm_id
        if not new_finding.get("owasp_category"):
            new_finding["owasp_category"] = category
        enriched.append(new_finding)
    return enriched


def _build_control_matrix(
    findings: list[dict[str, Any]],
    standard: str,
    tested_controls: list[str] | tuple[str, ...] | set[str] | None = None,
    dast_verdicts: dict[str, bool] | None = None,
) -> dict[str, list[str]]:
    """Partition tested controls into passed, failed, and not-applicable."""
    is_llm = "llm" in (standard or "").lower()
    if is_llm:
        total_controls = set(MAPPED_LLM_CONTROLS) | set(
            NOT_APPLICABLE_STATIC_LLM_CONTROLS
        )
        default_tested = set(MAPPED_LLM_CONTROLS)
        attr_name, owasp_index = "owasp_llm_id", 1
    else:
        total_controls = set(OWASP_MCP_CATEGORIES)
        default_tested = set(MAPPED_MCP_CONTROLS)
        attr_name, owasp_index = "owasp_mcp_id", 0

    if tested_controls is None:
        tested_set = set(default_tested) & total_controls
    else:
        tested_set = {
            str(control) for control in tested_controls
        } & total_controls

    failed_ids: set[str] = set()
    for finding in findings:
        if str(finding.get("severity") or "INFO").upper() == "INFO":
            continue
        control_id = str(finding.get(attr_name) or "")
        if control_id not in tested_set:
            control_id = _rule_to_owasp(
                str(finding.get("rule_id") or finding.get("issue_id") or ""),
                str(
                    finding.get("cwe_id")
                    or finding.get("cwe")
                    or finding.get("cwe_ids")
                    or ""
                ),
            )[owasp_index]
        if control_id in tested_set:
            failed_ids.add(control_id)

    for control_id, passed in (dast_verdicts or {}).items():
        key = str(control_id)
        if key in tested_set and not passed:
            failed_ids.add(key)

    return {
        "tested_passed": sorted(c for c in tested_set if c not in failed_ids),
        "tested_failed": sorted(failed_ids),
        "not_applicable_static": sorted(total_controls - tested_set),
    }


def build_compliance_scorecard(
    findings: list[dict[str, Any]],
    standard: str = "owasp-mcp-top-10",
    tested_controls: list[str] | tuple[str, ...] | set[str] | None = None,
) -> dict[str, Any]:
    """Compute a per-category OWASP compliance scorecard from enriched findings."""
    findings = list(findings or [])
    is_llm = "llm" in (standard or "").lower()
    if is_llm:
        total_controls = set(MAPPED_LLM_CONTROLS) | set(
            NOT_APPLICABLE_STATIC_LLM_CONTROLS
        )
        default_tested = set(MAPPED_LLM_CONTROLS)
    else:
        total_controls = set(OWASP_MCP_CATEGORIES)
        default_tested = set(MAPPED_MCP_CONTROLS)

    total_count = len(total_controls)
    if tested_controls is None:
        tested_set = set(default_tested) & total_controls
    else:
        tested_set = {
            str(control) for control in tested_controls
        } & total_controls
    tested_count = len(tested_set)
    coverage_pct = (
        round(tested_count / total_count * 100, 1) if total_count else 0.0
    )

    categories: dict[str, dict[str, Any]] = {}
    for cat in OWASP_MCP_CATEGORIES:
        categories[cat] = {
            "name": OWASP_MCP_CATEGORIES[cat],
            "count": 0,
            "severity_counts": {sev: 0 for sev in _SEVERITY_DEDUCTIONS},
        }

    for finding in findings:
        mcp_id = str(finding.get("owasp_mcp_id") or "")
        if mcp_id not in categories:
            mcp_id = _rule_to_owasp(
                str(finding.get("rule_id") or finding.get("issue_id") or ""),
                str(
                    finding.get("cwe_id")
                    or finding.get("cwe")
                    or finding.get("cwe_ids")
                    or ""
                ),
            )[0]
        if mcp_id not in categories:
            mcp_id = "MCP04"
        severity = str(finding.get("severity") or "INFO").upper()
        if severity not in _SEVERITY_DEDUCTIONS:
            severity = "INFO"
        categories[mcp_id]["count"] += 1
        categories[mcp_id]["severity_counts"][severity] += 1

    # TASK-133: score = tested_passed / total_count (INFO never fails a control)
    control_matrix = _build_control_matrix(
        findings, standard, tested_controls=tested_set
    )
    tested_passed = control_matrix["tested_passed"]
    score = round(100 * len(tested_passed) / total_count) if total_count else 0
    tested_pass_rate_pct = (
        round(100 * len(tested_passed) / tested_count, 1)
        if tested_count
        else 0.0
    )
    if control_matrix["tested_failed"]:
        tier = "NON_COMPLIANT"
    elif tested_count < total_count:
        tier = "PARTIAL_COMPLIANT"
    else:
        tier = "COMPLIANT"

    return {
        "standard": standard,
        "score": score,
        "tier": tier,
        "findings_count": len(findings),
        "categories": categories,
        "control_matrix": control_matrix,
        "tested_count": tested_count,
        "total_count": total_count,
        "coverage_pct": coverage_pct,
        "coverage_ratio": (
            tested_count / total_count if total_count else 0.0
        ),
        "tested_controls": sorted(tested_set),
        "untested_controls": sorted(total_controls - tested_set),
        "tested_pass_rate_pct": tested_pass_rate_pct,
    }


def _parse_cwe_ids(cwe_id: Any) -> list[int]:
    if cwe_id is None:
        return []
    parts = cwe_id if isinstance(cwe_id, (list, tuple)) else [cwe_id]
    text = " ".join(str(c) for c in parts)
    return [int(m) for m in re.findall(r"CWE-(\d+)", text, flags=re.IGNORECASE)]


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-") or "package"


def _component_name(record: Any) -> str:
    if isinstance(record, dict):
        return str(
            record.get("matched_package")
            or record.get("server_name")
            or "unknown"
        )
    return str(
        getattr(record, "matched_package", None)
        or getattr(record, "server_name", "unknown")
    )


def _component_version(record: Any) -> str:
    if isinstance(record, dict):
        return str(record.get("matched_version") or "0.0.0")
    return str(getattr(record, "matched_version", None) or "0.0.0")


def _component_purl(record: Any) -> str:
    purl = (
        record.get("matched_purl")
        if isinstance(record, dict)
        else getattr(record, "matched_purl", None)
    )
    if purl:
        return str(purl)
    return (
        f"pkg:mcp/{_slug(_component_name(record))}"
        f"@{_component_version(record)}"
    )


def _cyclonedx_components(records: list[Any]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    for record in records or []:
        purl = _component_purl(record)
        components.append(
            {
                "type": "application",
                "bom-ref": purl,
                "name": _component_name(record),
                "version": _component_version(record),
                "purl": purl,
            }
        )
    return components


def _cyclonedx_vulns(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    vulns: list[dict[str, Any]] = []
    for finding in findings:
        vuln_id = str(
            finding.get("cve_id")
            or finding.get("advisory_id")
            or finding.get("rule_id")
            or "UNKNOWN"
        )
        reach = str(finding.get("reachability") or "UNKNOWN").upper()
        state = _REACHABILITY_STATE.get(reach, "unknown")
        entry: dict[str, Any] = {
            "id": vuln_id,
            "analysis": {"state": state},
        }
        cwes = _parse_cwe_ids(
            finding.get("cwe_id")
            or finding.get("cwe")
            or finding.get("cwe_ids")
        )
        if cwes:
            entry["cwes"] = cwes
        title = finding.get("title")
        if title:
            entry["description"] = str(title)
        message = finding.get("message")
        if message:
            entry["detail"] = str(message)
        props: list[dict[str, str]] = []
        if finding.get("owasp_mcp_id"):
            props.append(
                {"name": "verity:owasp:mcp", "value": str(finding["owasp_mcp_id"])}
            )
        if finding.get("owasp_llm_id"):
            props.append(
                {"name": "verity:owasp:llm", "value": str(finding["owasp_llm_id"])}
            )
        if props:
            entry["properties"] = props
        vulns.append(entry)
    return vulns


def render_scan_cyclonedx(
    records: list[Any],
    findings: list[dict[str, Any]] | None = None,
    include_vulns: bool = False,
    configs: list[Any] | None = None,
) -> dict[str, Any]:
    """Render scan inventory/records as a CycloneDX 1.6 JSON document."""
    enriched = enrich_findings_with_owasp(list(findings or []))
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC)
            .isoformat()
            .replace("+00:00", "Z"),
            "tools": [
                {
                    "vendor": "Verity",
                    "name": "Verity MCP Security Scanner",
                    "version": _verity_core_version(),
                }
            ],
        },
        "components": _cyclonedx_components(list(records or [])),
    }
    if include_vulns:
        bom["vulnerabilities"] = _cyclonedx_vulns(enriched)
    return bom


def render_scan_spdx(
    records: list[Any],
    configs: list[Any] | None = None,
) -> dict[str, Any]:
    """Render scan inventory/records as an SPDX 2.3 JSON document."""
    packages: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []

    for index, record in enumerate(records or [], start=1):
        name = _component_name(record)
        version = _component_version(record)
        spdx_id = f"SPDXRef-Package-{index}-{_slug(name)}"
        package: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        purl = _component_purl(record)
        if purl:
            package["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ]
        packages.append(package)
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Verity-MCP-SBOM",
        "documentNamespace": f"https://verity.dev/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(UTC)
            .isoformat()
            .replace("+00:00", "Z"),
            "creators": [f"Tool: Verity-{_verity_core_version()}"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def _server_identity(record: Any) -> str:
    name = _component_name(record)
    if isinstance(record, dict):
        config_path = str(record.get("config_path") or "")
        client_type = str(record.get("client_type") or "")
    else:
        config_path = str(getattr(record, "config_path", "") or "")
        ct = getattr(record, "client_type", "")
        client_type = str(getattr(ct, "value", ct) or "")
    return f"{client_type}::{name}::{config_path}"


def build_inventory_snapshot(
    records: list[Any],
    configs: list[Any] | None = None,
) -> dict[str, Any]:
    """Build a serializable MCP inventory snapshot from audit records."""
    servers: dict[str, dict[str, Any]] = {}
    for record in records or []:
        key = _server_identity(record)
        if isinstance(record, dict):
            entry = {
                "server_name": str(record.get("server_name") or ""),
                "client_type": str(record.get("client_type") or ""),
                "config_path": str(record.get("config_path") or ""),
                "matched_package": record.get("matched_package"),
                "matched_version": record.get("matched_version"),
                "matched_purl": record.get("matched_purl"),
                "tools_exposed": list(record.get("tools_exposed") or []),
            }
        else:
            ct = getattr(record, "client_type", "")
            entry = {
                "server_name": str(getattr(record, "server_name", "")),
                "client_type": str(getattr(ct, "value", ct) or ""),
                "config_path": str(getattr(record, "config_path", "") or ""),
                "matched_package": getattr(record, "matched_package", None),
                "matched_version": getattr(record, "matched_version", None),
                "matched_purl": getattr(record, "matched_purl", None),
                "tools_exposed": list(
                    getattr(record, "tools_exposed", ()) or ()
                ),
            }
        servers[key] = entry
    return {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC)
        .isoformat()
        .replace("+00:00", "Z"),
        "servers": servers,
    }


def compare_inventory_snapshots(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare two inventory snapshots and report additions/removals/changes."""
    before_servers: dict[str, Any] = (before or {}).get("servers") or {}
    after_servers: dict[str, Any] = (after or {}).get("servers") or {}

    before_keys = set(before_servers)
    after_keys = set(after_servers)

    added_keys = sorted(after_keys - before_keys)
    removed_keys = sorted(before_keys - after_keys)
    changed_keys = sorted(
        key
        for key in before_keys & after_keys
        if before_servers.get(key) != after_servers.get(key)
    )

    has_drift = bool(added_keys or removed_keys or changed_keys)

    return {
        "has_drift": has_drift,
        "added_servers": [after_servers[k] for k in added_keys],
        "removed_servers": [before_servers[k] for k in removed_keys],
        "changed_servers": [after_servers[k] for k in changed_keys],
        "added_count": len(added_keys),
        "removed_count": len(removed_keys),
        "changed_count": len(changed_keys),
    }


def save_inventory_baseline(path: str | Path, snapshot: dict[str, Any]) -> None:
    """Persist an inventory snapshot to ``path`` as JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True), encoding="utf-8"
    )


def load_inventory_baseline(path: str | Path) -> dict[str, Any]:
    """Load an inventory snapshot from ``path``."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Inventory baseline not found: {path}")
    return json.loads(target.read_text(encoding="utf-8"))


def build_audit_records(configs: list[Any] | None) -> list[Any]:
    """Convert ``DiscoveredServerConfig``/dict entries into ``ServerAuditRecord``."""
    try:
        from verity.discovery.models import ClientType, ServerAuditRecord
    except Exception:  # pragma: no cover - defensive
        return []

    records: list[Any] = []
    for cfg in configs or []:
        if isinstance(cfg, ServerAuditRecord):
            records.append(cfg)
            continue

        if isinstance(cfg, dict):
            server_name = str(cfg.get("server_name") or "")
            client_type_raw = cfg.get("client_type") or "custom"
            config_path = str(cfg.get("config_path") or "")
            matched_package = cfg.get("matched_package")
            matched_version = cfg.get("matched_version")
            matched_purl = cfg.get("matched_purl")
            tools_exposed = tuple(cfg.get("tools_exposed") or ())
        else:
            server_name = str(getattr(cfg, "server_name", "") or "")
            client_type_raw = getattr(cfg, "client_type", "custom")
            config_path = str(getattr(cfg, "config_path", "") or "")
            matched_package = getattr(cfg, "matched_package", None)
            matched_version = getattr(cfg, "matched_version", None)
            matched_purl = getattr(cfg, "matched_purl", None)
            tools_exposed = tuple(getattr(cfg, "tools_exposed", ()) or ())

        client_type_value = getattr(client_type_raw, "value", None)
        if client_type_value is None:
            client_type_value = str(client_type_raw)
        try:
            client_type = ClientType(str(client_type_value))
        except (ValueError, TypeError):
            client_type = ClientType.CUSTOM

        records.append(
            ServerAuditRecord(
                server_name=server_name,
                client_type=client_type,
                config_path=config_path,
                matched_package=matched_package,
                matched_version=matched_version,
                matched_purl=matched_purl,
                tools_exposed=tools_exposed,
            )
        )
    return records
