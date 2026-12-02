"""Deterministic cross-tool and cross-server toxic flow analysis."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from verity.ucp.models import CapabilityTag, ToolProfile


class ToxicFlowSeverity(StrEnum):
    """Severity of a toxic flow finding."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class ToxicFlowFinding:
    """A cross-tool / cross-server toxic flow finding."""

    flow_id: str
    severity: ToxicFlowSeverity
    title: str
    description: str
    untrusted_source_tools: tuple[str, ...] = ()
    private_data_tools: tuple[str, ...] = ()
    external_egress_tools: tuple[str, ...] = ()
    poisoned_tools: tuple[str, ...] = ()
    involved_servers: tuple[str, ...] = ()
    cwe_ids: tuple[str, ...] = ()
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize toxic flow finding to a dictionary."""
        return {
            "flow_id": self.flow_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "untrusted_source_tools": list(self.untrusted_source_tools),
            "private_data_tools": list(self.private_data_tools),
            "external_egress_tools": list(self.external_egress_tools),
            "poisoned_tools": list(self.poisoned_tools),
            "involved_servers": list(self.involved_servers),
            "cwe_ids": list(self.cwe_ids),
            "remediation": self.remediation,
        }


class ToxicFlowAnalyzer:
    """Correlate ToolProfile capability tags across single- and multi-server toolsets."""

    LETHAL_TRIFECTA = "VERITY-TOXIC-FLOW-LETHAL-TRIFECTA"
    POISONED_EXFIL = "VERITY-TOXIC-FLOW-POISONED-EXFIL"

    def analyze(
        self, profiles_by_server: dict[str, dict[str, ToolProfile]]
    ) -> list[ToxicFlowFinding]:
        """Analyze profiled toolsets for lethal trifectas and poisoned exfil flows."""
        findings: list[ToxicFlowFinding] = []
        if not profiles_by_server:
            return findings

        source: dict[str, list[str]] = {}
        private: dict[str, list[str]] = {}
        egress: dict[str, list[str]] = {}
        network: dict[str, list[str]] = {}
        poisoned: dict[str, list[str]] = {}

        for server, profiles in profiles_by_server.items():
            for name, profile in profiles.items():
                tags = {cap.tag for cap in profile.inferred_capabilities}
                has_net = CapabilityTag.NETWORK_ACCESS in tags
                has_side = CapabilityTag.EXTERNAL_SIDE_EFFECT in tags
                has_read = CapabilityTag.DATA_READ in tags
                has_write = CapabilityTag.DATA_WRITE in tags
                has_file = CapabilityTag.FILE_ACCESS in tags
                has_tenant = CapabilityTag.TENANT_SELECTOR in tags

                # Untrusted ingestion: network access without a direct egress sink.
                if has_net and not has_side:
                    source.setdefault(server, []).append(name)

                # External egress: explicit side-effect, OR network write.
                if has_side or (has_write and has_net):
                    egress.setdefault(server, []).append(name)

                # Private data access: data-bearing capability with no network
                # channel, so ingestion tools are not double-counted.
                if (has_read or has_file or has_tenant) and not has_net:
                    private.setdefault(server, []).append(name)

                # Any network-facing tool — used as an egress-capable sink when
                # poisoned metadata is present.
                if has_net:
                    network.setdefault(server, []).append(name)

                if (
                    profile.has_prompt_injection_indicators
                    or profile.has_unicode_anomalies
                ):
                    poisoned.setdefault(server, []).append(name)

        source_tools = tuple(t for tools in source.values() for t in tools)
        private_tools = tuple(t for tools in private.values() for t in tools)
        egress_tools = tuple(t for tools in egress.values() for t in tools)
        network_tools = tuple(t for tools in network.values() for t in tools)
        poisoned_tools = tuple(t for tools in poisoned.values() for t in tools)

        if source_tools and private_tools and egress_tools:
            servers = tuple(
                sorted({*source.keys(), *private.keys(), *egress.keys()})
            )
            findings.append(
                ToxicFlowFinding(
                    flow_id=self.LETHAL_TRIFECTA,
                    severity=ToxicFlowSeverity.CRITICAL,
                    title=(
                        "Lethal Trifecta: Untrusted Ingestion + Private Data + "
                        "External Egress"
                    ),
                    description=(
                        "Toolset combines untrusted external content ingestion, "
                        "private data access, and external egress capabilities, "
                        "enabling prompt-injection driven data exfiltration across "
                        "tools or servers."
                    ),
                    untrusted_source_tools=source_tools,
                    private_data_tools=private_tools,
                    external_egress_tools=egress_tools,
                    involved_servers=servers,
                    cwe_ids=("CWE-200", "CWE-74", "CWE-918"),
                    remediation=(
                        "Isolate ingestion, private-data access, and egress capability "
                        "in separate trust domains requiring human approval, and enforce "
                        "egress allowlists."
                    ),
                )
            )

        if poisoned_tools and (private_tools or egress_tools or network_tools):
            involved = set(poisoned.keys())
            if private_tools:
                involved.update(private.keys())
            if egress_tools:
                involved.update(egress.keys())
            if network_tools:
                involved.update(network.keys())
            findings.append(
                ToxicFlowFinding(
                    flow_id=self.POISONED_EXFIL,
                    severity=ToxicFlowSeverity.HIGH,
                    title=(
                        "Poisoned Tool Metadata Co-Located with Data Access or Egress"
                    ),
                    description=(
                        "Tools carry prompt-injection or unicode-obfuscation indicators "
                        "and co-occur with private data access or external egress."
                    ),
                    private_data_tools=private_tools,
                    external_egress_tools=egress_tools,
                    poisoned_tools=poisoned_tools,
                    involved_servers=tuple(sorted(involved)),
                    cwe_ids=("CWE-74", "CWE-200"),
                    remediation=(
                        "Remove prompt-injection directives and unicode obfuscation "
                        "from tool metadata; audit tool implementation for covert "
                        "behaviour."
                    ),
                )
            )

        return findings
