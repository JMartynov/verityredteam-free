"""Deterministic, injection-safe SKILL.md and AGENTS.md content for `verity init`."""

from __future__ import annotations

from pathlib import Path

__all__ = ["AGENTS_MD_SECTION", "VERITY_SKILL_MD", "VERITY_SKILL_REL_PATH"]

VERITY_SKILL_REL_PATH: Path = Path(".agents/skills/verity-security/SKILL.md")

VERITY_SKILL_MD: str = """# Verity Security Skill

This skill lists the Verity CLI commands that coding agents use when
auditing local MCP configuration files.

## Commands

- `verity scan` - audit local MCP configuration files.
- `verity scan --skills` - scan instruction files such as
  SKILL.md, AGENTS.md, and CLAUDE.md.
- `verity init` - scaffold Verity project files in the workspace.
- `verity test --demo` - run the bundled in-memory MCP demo targets.
- `verity serve` - start the Verity MCP server for IDE integration.

## Guidance

- Run `verity scan --skills` after editing this file.
- Keep this file deterministic.
- Run `verity scan --help` for the full flag list.
"""

AGENTS_MD_SECTION: str = """## Verity Security Scanner

Verity provides local MCP security scanning from the command line.
See `.agents/skills/verity-security/SKILL.md` for CLI guidance.
Run `verity scan` to audit the workspace.
"""
