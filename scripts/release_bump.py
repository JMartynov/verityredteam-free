#!/usr/bin/env python3
"""Deterministic release version bumping and consistency checks."""

from __future__ import annotations

import argparse
import difflib
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

SEMVER_PATTERN = r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?"
_NUMERIC_SEMVER = r"\d+\.\d+\.\d+"
_SEMVER_RE = re.compile(rf"^{SEMVER_PATTERN}$")

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent


def normalize_version(value: str) -> str:
    """Return the canonical ``X.Y.Z`` form of ``value``."""
    candidate = value.strip()
    if candidate[:1] in {"v", "V"}:
        candidate = candidate[1:]
    if not _SEMVER_RE.match(candidate):
        raise ValueError(f"invalid semver: {value!r}")
    return candidate


@dataclass(frozen=True)
class VersionRule:
    """A regex whose ``version`` named group is rewritten to the target version."""

    label: str
    pattern: re.Pattern[str]

    def find_versions(self, text: str) -> list[str]:
        return [match.group("version") for match in self.pattern.finditer(text)]

    def substitute(self, text: str, new_version: str) -> str:
        """Rewrite every ``version`` match in ``text``."""

        def _replace(match: re.Match[str]) -> str:
            start, end = match.span("version")
            offset = match.start()
            whole = match.group(0)
            return whole[: start - offset] + new_version + whole[end - offset :]

        return self.pattern.sub(_replace, text)


_REV_RULE = VersionRule(
    "rev", re.compile(rf"(?m)^(\s*rev:\s*v)(?P<version>{SEMVER_PATTERN})$")
)
_BADGE_RULE = VersionRule(
    "badge", re.compile(rf"badge/version-(?P<version>{_NUMERIC_SEMVER})(?=-|\.svg|$)")
)
_PYAPP_BADGE_RULE = VersionRule(
    "pyapp-badge", re.compile(rf"verity--redteam--core-v(?P<version>{_NUMERIC_SEMVER})")
)
_PYPROJECT_VERSION_RULE = VersionRule(
    "project.version",
    re.compile(
        rf'(?ms)^\[project\]\n(?:(?!^\[).)*?^version = "(?P<version>{SEMVER_PATTERN})"'
    ),
)
_INIT_VERSION_RULE = VersionRule(
    "dunder-version",
    re.compile(rf'(?m)^__version__ = "(?P<version>{SEMVER_PATTERN})"'),
)
_CLI_REFERENCE_RULES = (
    VersionRule("prints", re.compile(rf"prints `verity (?P<version>{SEMVER_PATTERN})`")),
    VersionRule("print", re.compile(rf"Print `verity (?P<version>{SEMVER_PATTERN})`")),
    VersionRule(
        "scan-banner", re.compile(rf"(?m)^verity (?P<version>{SEMVER_PATTERN}) — scan$")
    ),
    VersionRule(
        "test-banner", re.compile(rf"(?m)^verity (?P<version>{SEMVER_PATTERN}) — test$")
    ),
    VersionRule(
        "tool-object",
        re.compile(r'"tool": \{ "name": "verity", "version": "(?P<version>[^"]+)" \}'),
    ),
    VersionRule(
        "sarif-driver",
        re.compile(
            r'"tool": \{ "driver": \{ "name": "verity", '
            r'"version": "(?P<version>[^"]+)" \} \}'
        ),
    ),
    _REV_RULE,
)
_INDEX_RULES = (
    VersionRule(
        "version-print",
        re.compile(
            r'(\$ uv run python -c "import verity; print\(verity\.__version__\)"\n)'
            rf"(?P<version>{SEMVER_PATTERN})"
        ),
    ),
    VersionRule(
        "tool-version",
        re.compile(
            rf'("tool": "verity",\n(?:\s*)"version": ")(?P<version>{SEMVER_PATTERN})(")'
        ),
    ),
    VersionRule("rev", re.compile(rf"`rev: v(?P<version>{SEMVER_PATTERN})`")),
)
_CHANGELOG_RULE = VersionRule(
    "current-version",
    re.compile(rf"(?m)^(Current Version:\s*v)(?P<version>{SEMVER_PATTERN})$"),
)
_TASK_BOARD_RULE = VersionRule(
    "current-release",
    re.compile(rf"(?m)^(Current Release:\s*v)(?P<version>{SEMVER_PATTERN})$"),
)
_SKILL_RULE = VersionRule(
    "skill-frontmatter",
    re.compile(rf"(?ms)\A---\n(?:(?!^---).)*?^version:\s*(?P<version>{SEMVER_PATTERN})\s*$"),
)

_TARGET_SPECS: tuple[tuple[str, tuple[VersionRule, ...], bool], ...] = (
    ("pyproject.toml", (_PYPROJECT_VERSION_RULE,), True),
    ("src/verity/__init__.py", (_INIT_VERSION_RULE,), True),
    ("README.md", (_REV_RULE, _BADGE_RULE, _PYAPP_BADGE_RULE), False),
    ("docs/cli/reference.md", _CLI_REFERENCE_RULES, False),
    ("docs/index.md", _INDEX_RULES, False),
    ("CHANGELOG.md", (_CHANGELOG_RULE,), False),
    ("TASK_BOARD.md", (_TASK_BOARD_RULE,), False),
)


@dataclass(frozen=True)
class VersionTarget:
    """A file plus the rules that describe its version references."""

    path: Path
    rules: tuple[VersionRule, ...]
    required: bool = False


@dataclass
class BumpResult:
    """Outcome of :func:`bump_repo`."""

    changed: list[Path] = field(default_factory=list)
    unchanged: list[Path] = field(default_factory=list)
    missing: list[Path] = field(default_factory=list)
    diffs: str = ""
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return not self.missing


@dataclass
class CheckResult:
    """Outcome of :func:`check_repo`."""

    expected: str
    ok: bool
    lines: list[str] = field(default_factory=list)


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return str(path.relative_to(repo_root))
    except ValueError:
        return str(path)


def _iter_skill_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for pattern in ("skills/*/SKILL.md", ".agents/skills/*/SKILL.md"):
        found.extend(sorted(root.glob(pattern)))
    return found


def discover_version_targets(repo_root: Path) -> list[VersionTarget]:
    """Return every deterministic version target present under ``repo_root``."""
    root = Path(repo_root)
    targets: list[VersionTarget] = []
    for relative, rules, required in _TARGET_SPECS:
        path = root / relative
        if required or path.exists():
            targets.append(VersionTarget(path=path, rules=rules, required=required))
    for skill_path in _iter_skill_files(root):
        targets.append(VersionTarget(path=skill_path, rules=(_SKILL_RULE,), required=False))
    return targets


def _read_pyproject_version(path: Path) -> str:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    version = data["project"]["version"]
    if not isinstance(version, str):
        raise ValueError("pyproject.toml [project].version must be a string")
    return normalize_version(version)


def bump_repo(repo_root: Path, new_version: str, *, dry_run: bool = False) -> BumpResult:
    """Update every version reference, or preview the change when ``dry_run`` is set."""
    version = normalize_version(new_version)
    root = Path(repo_root)
    result = BumpResult(dry_run=dry_run)
    diffs: list[str] = []
    for target in discover_version_targets(root):
        if not target.path.exists():
            result.missing.append(target.path)
            continue
        original = target.path.read_text(encoding="utf-8")
        updated = original
        for rule in target.rules:
            updated = rule.substitute(updated, version)
        if updated == original:
            result.unchanged.append(target.path)
            continue
        relative = _display_path(target.path, root)
        diffs.extend(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=relative,
                tofile=relative,
            )
        )
        result.changed.append(target.path)
        if not dry_run:
            target.path.write_text(updated, encoding="utf-8")
    result.diffs = "".join(diffs)
    return result


def check_repo(repo_root: Path, expected: str | None = None) -> CheckResult:
    """Verify every discovered version reference matches ``expected``."""
    root = Path(repo_root)
    if expected is None:
        target_version = _read_pyproject_version(root / "pyproject.toml")
    else:
        target_version = normalize_version(expected)

    result = CheckResult(expected=target_version, ok=True)
    for target in discover_version_targets(root):
        relative = _display_path(target.path, root)
        if not target.path.exists():
            if target.required:
                result.ok = False
                result.lines.append(f"MISSING {relative}")
            else:
                result.lines.append(f"SKIP {relative}")
            continue
        text = target.path.read_text(encoding="utf-8")
        versions: list[str] = []
        for rule in target.rules:
            versions.extend(rule.find_versions(text))
        if not versions:
            if target.required:
                result.ok = False
                result.lines.append(f"MISSING {relative} (no version reference)")
            else:
                result.lines.append(f"SKIP {relative} (no version reference)")
            continue
        drifted = sorted({value for value in versions if value != target_version})
        if drifted:
            result.ok = False
            result.lines.append(
                f"DRIFT {relative} expected {target_version} found {', '.join(drifted)}"
            )
        else:
            result.lines.append(f"OK {relative} ({target_version})")
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="release_bump.py",
        description="Bump or verify every deterministic version target in the repository.",
    )
    parser.add_argument("new_version", nargs="?", help="target semver, e.g. 0.2.23")
    parser.add_argument("--dry-run", action="store_true", help="print diffs without writing")
    parser.add_argument("--check", action="store_true", help="verify targets are consistent")
    parser.add_argument(
        "--repo-root", type=Path, default=DEFAULT_REPO_ROOT, help="repository root"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning a deterministic exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    repo_root: Path = args.repo_root

    if args.check:
        expected: str | None = None
        if args.new_version:
            try:
                expected = normalize_version(args.new_version)
            except ValueError as exc:
                print(exc, file=sys.stderr)
                return 2
        try:
            result = check_repo(repo_root, expected)
        except (OSError, KeyError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        for line in result.lines:
            print(line)
        verdict = "consistent" if result.ok else "inconsistent"
        print(f"expected {result.expected}: {verdict}")
        return 0 if result.ok else 1

    if not args.new_version:
        parser.error("new_version is required unless --check is used")

    try:
        version = normalize_version(args.new_version)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    result = bump_repo(repo_root, version, dry_run=args.dry_run)
    if args.dry_run and result.diffs:
        sys.stdout.write(result.diffs)
    verb = "would update" if args.dry_run else "updated"
    for path in result.changed:
        print(f"{verb} {_display_path(path, repo_root)}")
    for path in result.missing:
        print(f"missing {_display_path(path, repo_root)}", file=sys.stderr)
    if not result.changed:
        print(f"already at {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
