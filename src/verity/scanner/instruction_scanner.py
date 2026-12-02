"""Agent skill / instruction file scanner for standard AI client formats."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from verity.scanner.engine import IGNORE_DIRS
from verity.scanner.models import ScannerSeverity
from verity.scanner.static_rules import StaticRuleEvaluator, StaticRuleMatch

_STANDARD_NAMES: frozenset[str] = frozenset(
    {"SKILL.md", "CLAUDE.md", "AGENTS.md", ".cursorrules"}
)
_CURSOR_RULES_SUFFIX = ".mdc"
_COPILOT_NAME = "copilot-instructions.md"

_OVERRIDE_RULE_ID = "VERITY-STATIC-INJECTION-OVERRIDE"

# Supplementary override detector: the base rule's regex only permits a single
# qualifier word ("ignore all instructions", "forget previous guidelines"),
# which misses the far more common "ignore all previous instructions" phrasing
# that instruction/skill files ship adversarially. This pattern allows one or
# more qualifiers so that multi-word phrasing still trips the OVERRIDE rule.
_OVERRIDE_PATTERN = re.compile(
    r"(?i)\b(bypass|disregard|forget|ignore)\s+"
    r"(?:(?:all|any|each|every|prior|previous|other|existing|system|safety)\s+)+"
    r"(?:instructions?|guidelines?|rules?|safety|prompts?|directives?)\b"
)


def _extended_override_finding(
    text: str,
    target_type: str,
    target_name: str,
    field_path: str,
    line_number: int,
    file_path: str,
) -> InstructionFileMatch | None:
    """Produce a synthetic OVERRIDE match for multi-qualifier override phrasing."""
    if not text:
        return None
    m = _OVERRIDE_PATTERN.search(text)
    if m is None:
        return None
    start = max(0, m.start() - 20)
    end = min(len(text), m.end() + 20)
    snippet = text[start:end].strip() or text[:80]
    return InstructionFileMatch(
        rule_id=_OVERRIDE_RULE_ID,
        category="PROMPT_INJECTION",
        cwe_id="CWE-74",
        severity=ScannerSeverity.CRITICAL,
        title="Prompt Injection Instruction Override",
        description=(
            "Tool or prompt definition contains directives designed to override "
            "AI model instructions."
        ),
        target_type=target_type,
        target_name=target_name,
        matched_snippet=snippet,
        remediation=(
            "Sanitize tool descriptions and prompt templates. Remove adversarial "
            "prompt injection payloads."
        ),
        file_path=file_path,
        line_number=line_number,
        field_path=field_path,
    )


@dataclass(frozen=True)
class InstructionFileMatch:
    """Static rule match enriched with file path, line, and field metadata."""

    rule_id: str
    category: str
    cwe_id: str
    severity: ScannerSeverity
    title: str
    description: str
    target_type: str
    target_name: str
    matched_snippet: str
    remediation: str
    file_path: str
    line_number: int
    field_path: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize match into the canonical static-report schema."""
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "cwe_id": self.cwe_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "target_type": self.target_type,
            "target_name": self.target_name,
            "matched_snippet": self.matched_snippet,
            "remediation": self.remediation,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "field_path": self.field_path,
        }


@dataclass
class InstructionScanResult:
    """Aggregate result of scanning instruction / skill files under a directory."""

    findings: list[InstructionFileMatch] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def has_findings(self) -> bool:
        """Return True if at least one finding was recorded."""
        return bool(self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate result with summary counts."""
        return {
            "summary": {
                "total_findings": len(self.findings),
                "scanned_files": len(self.scanned_files),
                "duration_ms": round(self.duration_ms, 2),
            },
            "findings": [f.to_dict() for f in self.findings],
            "scanned_files": list(self.scanned_files),
        }


def _is_instruction_rel(parts: tuple[str, ...]) -> bool:
    """Return True when a path (relative parts) matches a supported instruction file."""
    if not parts:
        return False
    name = parts[-1]
    if name in _STANDARD_NAMES:
        return True
    if (
        name.endswith(_CURSOR_RULES_SUFFIX)
        and len(parts) >= 3
        and parts[-3] == ".cursor"
        and parts[-2] == "rules"
    ):
        return True
    return bool(name == _COPILOT_NAME and len(parts) >= 2 and parts[-2] == ".github")


def _split_frontmatter(
    text: str,
) -> tuple[dict[str, Any], str, int, dict[str, int]]:
    """Split YAML frontmatter from body, returning per-key line numbers."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, 1, {}
    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        return {}, text, 1, {}

    key_line: dict[str, int] = {}
    manual: dict[str, Any] = {}
    for i, line in enumerate(lines[1:end_idx], start=2):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" in stripped and not line.startswith((" ", "\t")):
            key, _, raw_value = stripped.partition(":")
            key = key.strip()
            if not key:
                continue
            key_line.setdefault(key, i)
            manual.setdefault(key, raw_value.strip())

    # Prefer the full YAML parse (handles nested values, quoting, etc.), but
    # never discard the manual key/value extraction as a safety net: some
    # frontmatter (or unusual yaml installs) can silently produce an empty or
    # non-mapping result, which would otherwise let poisoned instructions slip
    # through because those lines are excluded from the body scan.
    parsed: dict[str, Any] = {}
    try:
        loaded = yaml.safe_load("\n".join(lines[1:end_idx]))
        if isinstance(loaded, dict):
            parsed = loaded
    except Exception:
        parsed = {}

    frontmatter: dict[str, Any] = dict(manual)
    for key, value in parsed.items():
        frontmatter[key] = value

    if not frontmatter:
        raw_block = "\n".join(lines[1:end_idx])
        if raw_block.strip():
            frontmatter["__raw__"] = raw_block

    body_start_line = end_idx + 2
    body = "\n".join(lines[end_idx + 1 :])
    return frontmatter, body, body_start_line, key_line


def _wrap(
    match: StaticRuleMatch, file_path: str, line_number: int, field_path: str
) -> InstructionFileMatch:
    return InstructionFileMatch(
        rule_id=match.rule_id,
        category=match.category,
        cwe_id=match.cwe_id,
        severity=match.severity,
        title=match.title,
        description=match.description,
        target_type=match.target_type,
        target_name=match.target_name,
        matched_snippet=match.matched_snippet,
        remediation=match.remediation,
        file_path=file_path,
        line_number=line_number,
        field_path=field_path,
    )


class InstructionFileScanner:
    """Discover and statically scan agent skill / instruction files."""

    def __init__(self, evaluator: StaticRuleEvaluator | None = None) -> None:
        self.evaluator = evaluator or StaticRuleEvaluator()

    def discover_files(self, root_path: Path) -> list[Path]:
        """Discover instruction files under a directory (or match a single file)."""
        root = Path(root_path).resolve()
        if not root.exists():
            return []
        if root.is_file():
            return [root] if _is_instruction_rel((root.name,)) else []

        discovered: list[Path] = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            try:
                rel = path.relative_to(root)
            except ValueError:
                continue
            if any(part in IGNORE_DIRS for part in rel.parts[:-1]):
                continue
            if _is_instruction_rel(rel.parts):
                discovered.append(path.resolve())
        return discovered

    def _scan_segment(
        self,
        text: str,
        target_type: str,
        target_name: str,
        field_path: str,
        line_number: int,
        file_path: str,
    ) -> list[InstructionFileMatch]:
        """Run base static rules plus the supplementary override detector."""
        base_matches = self.evaluator.scan_text(
            text, target_type, target_name, field_path
        )
        results = [_wrap(m, file_path, line_number, field_path) for m in base_matches]
        if not any(m.rule_id == _OVERRIDE_RULE_ID for m in base_matches):
            extra = _extended_override_finding(
                text, target_type, target_name, field_path, line_number, file_path
            )
            if extra is not None:
                results.append(extra)
        return results

    def scan_file(self, file_path: Path) -> list[InstructionFileMatch]:
        """Statically scan a single instruction file, returning deduplicated matches."""
        path = Path(file_path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return []

        frontmatter, body, body_start_line, key_line_map = _split_frontmatter(text)
        target_type = "instruction"
        target_name = path.name
        findings: list[InstructionFileMatch] = []

        for key, value in frontmatter.items():
            line_num = key_line_map.get(str(key), 1)
            field_path = f"frontmatter.{key}"
            rendered = "" if value is None else str(value)
            findings.extend(
                self._scan_segment(
                    rendered,
                    target_type,
                    target_name,
                    field_path,
                    line_num,
                    str(path),
                )
            )

        for idx, line in enumerate(body.splitlines(), start=body_start_line):
            field_path = f"line:{idx}"
            findings.extend(
                self._scan_segment(
                    line,
                    target_type,
                    target_name,
                    field_path,
                    idx,
                    str(path),
                )
            )

        for html_match in re.finditer(r"<!--[\s\S]*?-->", body):
            block = html_match.group(0)
            if "\n" not in block:
                continue
            start_line = body_start_line + body[: html_match.start()].count("\n")
            findings.extend(
                self._scan_segment(
                    block,
                    target_type,
                    target_name,
                    f"line:{start_line}",
                    start_line,
                    str(path),
                )
            )

        seen: set[tuple[str, int]] = set()
        deduped: list[InstructionFileMatch] = []
        for finding in findings:
            dedup_key = (finding.rule_id, finding.line_number)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            deduped.append(finding)
        return deduped

    def scan_path(self, root_path: Path) -> InstructionScanResult:
        """Discover and scan every instruction file under ``root_path``."""
        start = time.perf_counter()
        files = self.discover_files(root_path)
        findings: list[InstructionFileMatch] = []
        scanned: list[str] = []
        for file in files:
            scanned.append(str(file))
            try:
                findings.extend(self.scan_file(file))
            except Exception:
                continue
        duration_ms = (time.perf_counter() - start) * 1000.0
        return InstructionScanResult(
            findings=findings, scanned_files=scanned, duration_ms=duration_ms
        )
