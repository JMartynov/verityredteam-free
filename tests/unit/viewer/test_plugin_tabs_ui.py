"""ATDD red tests for dynamic plugin tabs in the Verity local web viewer."""

from __future__ import annotations

import re
from importlib import resources

STATIC_DIR = resources.files("verity.viewer").joinpath("static")

PLUGIN_TAB_FALLBACK = re.compile(
    r'TABS\.includes\(\s*[A-Za-z_$][\w$]*\s*\)\s*\?\s*'
    r'[A-Za-z_$][\w$]*\s*:\s*"findings"'
)
PLUGIN_TAB_RESOLUTION = re.compile(
    r"store\.tabs|\b(?:is|has|resolve)[A-Z]\w*Tab\w*|\bpluginTab"
)
DYNAMIC_PLUGIN_PANEL = re.compile(
    r"""(?:el\(\s*["']section["']|createElement\(\s*["']section["']|"""
    r"""setAttribute\(\s*["']data-tab-panel["']|"""
    r"""["']data-tab-panel["']\s*:\s*(?:name|tabId|target|`)|"""
    r"""dataset\.tabPanel\s*=)"""
)
TAB_METADATA = re.compile(
    r"\b(?:tab|plugin|meta)[A-Za-z0-9_$]*\??\.(?:label|metadata)\b"
)


def _read_asset(name: str) -> str:
    """Return the text of a bundled static viewer asset."""
    return STATIC_DIR.joinpath(name).read_text(encoding="utf-8")


def _function_body(source: str, name: str) -> str:
    """Return the source body of a top-level JS function by name."""
    signature = re.search(
        rf"(?:export\s+)?(?:async\s+)?function\s+{re.escape(name)}"
        rf"\s*\([^)]*\)\s*\{{",
        source,
    )
    assert signature is not None, f"Function {name!r} not found in app.js"
    start = signature.end()
    depth = 1
    for index in range(start, len(source)):
        char = source[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start:index]
    raise AssertionError(f"Unbalanced braces for function {name!r}")


def test_activate_and_apply_tab_do_not_hardcode_findings_fallback() -> None:
    """Plugin tab ids must not be discarded by a hardcoded findings fallback."""
    source = _read_asset("app.js")
    for name in ("activate", "applyTab"):
        body = _function_body(source, name)
        assert not PLUGIN_TAB_FALLBACK.search(body), (
            f"{name}() must resolve dynamic plugin tabs instead of only "
            'using TABS.includes(tabId) ? tabId : "findings"'
        )


def test_activate_and_apply_tab_resolve_registered_plugin_tabs() -> None:
    """Both tab entry points must consult store.tabs or a resolution helper."""
    source = _read_asset("app.js")
    for name in ("activate", "applyTab"):
        body = _function_body(source, name)
        assert PLUGIN_TAB_RESOLUTION.search(body), (
            f"{name}() must resolve plugin tab ids from store.tabs or a helper"
        )


def test_plugin_tab_has_dynamic_panel_container() -> None:
    """Viewer must provide a generic panel for dynamically registered tabs."""
    html = _read_asset("index.html")
    source = _read_asset("app.js")
    has_plugin_panel = (
        'data-tab-panel="plugin-' in html
        or DYNAMIC_PLUGIN_PANEL.search(source) is not None
    )
    assert has_plugin_panel, (
        'Expected a generic plugin tab panel (data-tab-panel="plugin-...") '
        "in index.html or created dynamically in app.js"
    )


def test_mount_view_renders_plugin_metadata_or_payloads() -> None:
    """mountView must render plugin tabs instead of only VIEW_MODULES lookups."""
    source = _read_asset("app.js")
    body = _function_body(source, "mountView")
    assert re.search(r"plugin|store\.tabs", body, re.IGNORECASE), (
        "mountView() must branch on dynamically registered plugin tabs"
    )
    assert TAB_METADATA.search(source) is not None, (
        "app.js must render plugin tab metadata such as tab.label/tab.metadata"
    )
