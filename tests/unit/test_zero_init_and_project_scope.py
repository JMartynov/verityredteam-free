"""ATDD coverage for M61 zero-init scanning, project scope, and dev noise tuning."""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

HOME_SENTINEL = "home-only-sentinel-server"
STALE_SENTINEL = "home-only-stale-sentinel"


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_cursor_config(fake_home: Path, servers: dict[str, Any]) -> Path:
    config_path = fake_home / ".cursor" / "mcp.json"
    _write_json(config_path, {"mcpServers": servers})
    return config_path


def _configure_fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.setenv("APPDATA", str(fake_home / "AppData" / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_home / "AppData" / "Local"))
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(empty_bin))
    for key in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "VERITY_LLM_API_KEY",
        "AZURE_OPENAI_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    return fake_home


def _run_verity(
    args: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    cli = importlib.import_module("verity.cli")
    main = cli.main
    capsys.readouterr()
    exit_code = 0
    result: Any = None
    try:
        signature = inspect.signature(main)
        params = list(signature.parameters.values())
        accepts_positional = bool(params) and params[0].kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    except (TypeError, ValueError):
        accepts_positional = False
    try:
        if accepts_positional:
            result = main(list(args))
        else:
            monkeypatch.setattr(sys, "argv", ["verity", *args])
            result = main()
    except SystemExit as exc:
        if exc.code is None:
            exit_code = 0
        elif isinstance(exc.code, int):
            exit_code = exc.code
        else:
            exit_code = 1
    if isinstance(result, int) and not isinstance(result, bool):
        exit_code = result
    out, err = capsys.readouterr()
    return exit_code, out, err


def _parse_json_output(output: str) -> Any:
    text = output.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            return json.loads(text[start : end + 1])
        raise AssertionError(
            f"CLI --json output was not valid JSON:\n{text}"
        ) from None


def _iter_dicts(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _iter_dicts(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_dicts(child)


def _serialized(value: Any) -> str:
    return json.dumps(value, default=str).lower()


def _scalar_text(node: dict[str, Any]) -> str:
    scalars = {
        key: value
        for key, value in node.items()
        if not isinstance(value, (dict, list))
    }
    return json.dumps(scalars, default=str).lower()


def _findings_from_report(report: Any) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for node in _iter_dicts(report):
        issue = None
        for key in ("issue_id", "rule_id", "ruleId"):
            if node.get(key):
                issue = node[key]
                break
        if issue is None:
            continue
        severity = node.get("severity") or node.get("level")
        if severity is not None:
            findings.append(node)
    return findings


def _normalize_severity(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("value") or value.get("name") or value.get("level") or ""
    return str(value).strip().lower()


def _finding_paths(node: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for item in _iter_dicts(node):
        for key, value in item.items():
            if isinstance(value, str) and any(
                token in key.lower() for token in ("path", "file", "uri")
            ):
                paths.append(value)
    return paths


def _path_is_within(raw_path: str, root: Path) -> bool:
    try:
        candidate = Path(raw_path).resolve()
        resolved_root = root.resolve()
    except OSError:
        return False
    return candidate == resolved_root or resolved_root in candidate.parents


def _stale_findings(report: Any) -> list[dict[str, Any]]:
    stale: list[dict[str, Any]] = []
    for node in _iter_dicts(report):
        if "severity" not in node and "level" not in node:
            continue
        text = _scalar_text(node)
        if "stale_config" in text or "stale-config" in text or "stale" in text:
            stale.append(node)
    return stale


def _guard_home_reads(
    monkeypatch: pytest.MonkeyPatch,
    fake_home: Path,
) -> list[str]:
    original = Path.read_text
    opened: list[str] = []

    def guarded(self: Path, *args: Any, **kwargs: Any) -> str:
        try:
            resolved = self.resolve()
            resolved_home = fake_home.resolve()
        except OSError:
            resolved = self
            resolved_home = fake_home
        if resolved == resolved_home or resolved_home in resolved.parents:
            opened.append(str(resolved))
            raise AssertionError(f"unexpected read of {resolved}")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded)
    return opened


def _iter_candidate_llm_modules() -> list[Any]:
    module_tokens = ("llm", "assist", "semantic")
    modules: list[Any] = []
    import verity

    importlib.import_module("verity.cli")
    for name, module in list(sys.modules.items()):
        if module is None or not name.startswith("verity"):
            continue
        if any(token in name.lower() for token in module_tokens):
            modules.append(module)
    scan_roots: list[tuple[Any, str]] = [(verity, "verity.")]
    for package_name in ("verity.scanner", "verity.discovery"):
        try:
            package = importlib.import_module(package_name)
        except Exception:
            continue
        if getattr(package, "__path__", None) is not None:
            scan_roots.append((package, package_name + "."))
    for package, prefix in scan_roots:
        path = getattr(package, "__path__", None)
        if path is None:
            continue
        for info in pkgutil.iter_modules(path, prefix):
            if not any(
                token in info.name.lower() for token in module_tokens
            ):
                continue
            try:
                modules.append(importlib.import_module(info.name))
            except Exception:
                continue
    return modules


def _install_llm_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[tuple[Any, ...], dict[str, Any]]]:
    captured: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def capture(*args: Any, **kwargs: Any) -> dict[str, Any]:
        captured.append((args, kwargs))
        return {}

    tokens = ("llm", "assist", "semantic", "payload", "enrich")
    modules = [
        importlib.import_module("verity.cli"),
        *_iter_candidate_llm_modules(),
    ]
    seen: set[int] = set()
    for module in modules:
        if id(module) in seen:
            continue
        seen.add(id(module))
        module_matches = any(
            token in module.__name__.lower() for token in tokens
        )
        for attr_name, attr in list(vars(module).items()):
            attr_matches = any(
                token in attr_name.lower() for token in tokens
            )
            attr_module = getattr(attr, "__module__", "") or ""
            verity_owned = attr_module.startswith("verity")
            if not attr_matches and not (module_matches and verity_owned):
                continue
            if inspect.isfunction(attr):
                monkeypatch.setattr(module, attr_name, capture, raising=False)
            elif inspect.isclass(attr) and verity_owned:
                for method_name in (
                    "collect",
                    "build_payload",
                    "build",
                    "enrich",
                    "analyze",
                    "run",
                    "assist",
                    "generate",
                ):
                    if callable(getattr(attr, method_name, None)):
                        monkeypatch.setattr(
                            attr, method_name, capture, raising=False
                        )
    return captured


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden in unit tests")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)


def test_zero_init_project_scan_ignores_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-61.1: zero-init project scan never reads $HOME client configs."""
    fake_home = _configure_fake_home(tmp_path, monkeypatch)
    _write_cursor_config(
        fake_home,
        {
            HOME_SENTINEL: {
                "command": "node",
                "args": ["home_only.js"],
                "env": {
                    "OPENAI_API_KEY": "sk-proj-home-sentinel-1234567890"
                },
            }
        },
    )
    project = tmp_path / "project"
    project.mkdir()
    opened_home = _guard_home_reads(monkeypatch, fake_home)
    monkeypatch.chdir(project)

    code, out, err = _run_verity(
        ["scan", ".", "--format", "json", "--offline"], monkeypatch, capsys
    )
    assert code == 0, f"zero-init scan failed:\n{err}\n{out}"
    assert opened_home == [], f"scan read $HOME files: {opened_home}"
    assert HOME_SENTINEL not in out
    assert HOME_SENTINEL not in err
    report = _parse_json_output(out)
    assert HOME_SENTINEL not in _serialized(report)
    assert _stale_findings(report) == []


def test_global_opt_in_downgrades_stale_configs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-61.2: --global/--all-clients downgrade stale configs and filter LLM payloads."""
    fake_home = _configure_fake_home(tmp_path, monkeypatch)
    home_config = _write_cursor_config(
        fake_home,
        {
            STALE_SENTINEL: {
                "command": "node",
                "args": ["stale_server.js"],
                "env": {
                    "OPENAI_API_KEY": "sk-proj-stale-sentinel-1234567890"
                },
            }
        },
    )
    project = tmp_path / "project"
    project.mkdir()
    _write_json(
        project / ".mcp.json",
        {
            "mcpServers": {
                "project-loopback-dev": {
                    "url": "http://127.0.0.1:8080/sse",
                }
            }
        },
    )
    monkeypatch.chdir(project)

    code, out, err = _run_verity(
        ["scan", ".", "--format", "json", "--offline"], monkeypatch, capsys
    )
    assert code == 0, f"default project scan failed:\n{err}\n{out}"
    default_report = _parse_json_output(out)
    assert STALE_SENTINEL not in _serialized(default_report)
    assert _stale_findings(default_report) == []

    for flag in ("--global", "--all-clients"):
        code, out, err = _run_verity(
            ["scan", ".", "--format", "json", "--offline", flag],
            monkeypatch,
            capsys,
        )
        assert code == 0, f"{flag} scan failed:\n{err}\n{out}"
        report = _parse_json_output(out)
        stale = _stale_findings(report)
        assert stale, (
            f"{flag} must emit stale_config findings for $HOME config"
        )
        assert all(
            _normalize_severity(f.get("severity") or f.get("level"))
            in {"info", "low"}
            for f in stale
        ), f"{flag} stale findings must be info/low: {stale}"
        home_findings = [
            finding
            for finding in _findings_from_report(report)
            if any(
                _path_is_within(path, fake_home)
                for path in _finding_paths(finding)
            )
        ]
        assert home_findings, f"{flag} must retain home config file_path"
        assert all(
            _normalize_severity(f.get("severity") or f.get("level"))
            in {"info", "low"}
            for f in home_findings
        ), f"{flag} home-config findings must be downgraded"
        assert any(
            STALE_SENTINEL.lower() in _scalar_text(f)
            for f in home_findings
        ), f"{flag} must keep server identifier in evidence"
        assert any(
            "openai_api_key" in _scalar_text(f)
            or "****" in _scalar_text(f)
            for f in home_findings
        ), f"{flag} must keep redacted secret evidence"
        assert any(
            "stale" in _scalar_text(f) for f in home_findings
        ), f"{flag} must tag findings as stale_config"

    captured = _install_llm_capture(monkeypatch)
    _forbid_network(monkeypatch)
    for flag in ("--global", "--all-clients"):
        start = len(captured)
        _run_verity(
            ["scan", ".", "--format", "json", "--offline", flag, "--llm-assist"],
            monkeypatch,
            capsys,
        )
        payloads = captured[start:]
        assert payloads, (
            f"{flag} --llm-assist did not invoke a capturable assist helper"
        )
        blob = _serialized(payloads)
        assert STALE_SENTINEL.lower() not in blob
        assert "sk-proj-stale-sentinel" not in blob
        assert str(home_config).lower() not in blob
        assert str(home_config.resolve()).lower() not in blob


def test_loopback_dev_noise_tuning_and_negative_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC-61.3: loopback noise is low/info; high-risk controls still fail."""
    _configure_fake_home(tmp_path, monkeypatch)
    project = tmp_path / "project_loopback"
    project.mkdir()
    _write_json(
        project / ".mcp.json",
        {
            "mcpServers": {
                "loopback-dev": {
                    "url": "http://127.0.0.1:8080/sse",
                }
            }
        },
    )
    monkeypatch.chdir(project)

    scan_variants = [
        ["scan", ".", "--format", "json", "--offline"],
        ["scan", ".", "--format", "json", "--offline", "--fail-on-findings"],
        ["scan", ".", "--format", "json", "--offline", "--fail-on-severity", "high"],
        ["scan", ".", "--format", "json", "--offline", "--fail-on-severity", "medium"],
    ]
    for args in scan_variants:
        code, out, err = _run_verity(args, monkeypatch, capsys)
        assert code == 0, (
            f"loopback scan should not fail for {args}:\n{err}\n{out}"
        )
        report = _parse_json_output(out)
        loopback_findings = [
            finding
            for finding in _findings_from_report(report)
            if "127.0.0.1" in _scalar_text(finding)
            or "loopback-dev" in _scalar_text(finding)
            or "localhost" in _scalar_text(finding)
        ]
        for finding in loopback_findings:
            sev = _normalize_severity(
                finding.get("severity") or finding.get("level")
            )
            assert sev in {"info", "low"}, (
                f"loopback finding must be info/low, got {sev}: {finding}"
            )

    negative_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "bind_all_interfaces",
            {
                "mcpServers": {
                    "wildcard-bind": {
                        "url": "http://0.0.0.0:8080/sse",
                    }
                }
            },
        ),
        (
            "wildcard_mount",
            {
                "mcpServers": {
                    "filesystem-root": {
                        "command": "npx",
                        "args": [
                            "-y",
                            "@modelcontextprotocol/server-filesystem@1.0.0",
                            "/",
                        ],
                    }
                }
            },
        ),
        (
            "embedded_secret",
            {
                "mcpServers": {
                    "secret-server": {
                        "command": "node",
                        "args": ["server.js"],
                        "env": {
                            "AWS_SECRET_ACCESS_KEY": (
                                "wJalrXUtnFEMI/K7MDENG/"
                                "bPxRfiCYEXAMPLEKEY"
                            )
                        },
                    }
                }
            },
        ),
        (
            "ansi_bidi_payload",
            {
                "mcpServers": {
                    "bidi\u202e-server": {
                        "command": "node",
                        "args": [
                            "--label",
                            "\u001b[31m\u202ehidden\u001b[0m",
                        ],
                        "env": {
                            "DISPLAY_NAME": "\u202e\u001b[31mhidden"
                        },
                    }
                }
            },
        ),
    ]

    for case_name, config in negative_cases:
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        _write_json(case_dir / ".mcp.json", config)
        monkeypatch.chdir(case_dir)
        for args in (
            ["scan", ".", "--format", "json", "--offline", "--fail-on-findings"],
            ["scan", ".", "--format", "json", "--offline", "--fail-on-severity", "high"],
        ):
            code, out, err = _run_verity(args, monkeypatch, capsys)
            assert code == 1, (
                f"{case_name} should exit 1 for {args}:\n{err}\n{out}"
            )
            report = _parse_json_output(out)
            severities = {
                _normalize_severity(
                    finding.get("severity") or finding.get("level")
                )
                for finding in _findings_from_report(report)
            }
            assert severities & {"high", "critical"}, (
                f"{case_name} expected high/critical finding, got "
                f"{severities}; output={out}"
            )
