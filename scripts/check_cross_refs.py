"""Validate cross-repo thread references in pull request bodies (M69 / TASK-126-FREE)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

DEFAULT_MAX_LINKS = 2
HTTP_OK = 200
HTTP_NOT_FOUND = 404
GITHUB_API_ISSUES_URL = "https://api.github.com/repos/{owner}/{repo}/issues/{number}"

_FENCED_CODE_RE = re.compile(
    r"(?ms)^[ \t]*(?:```|~~~)[^\n]*\n.*?^[ \t]*(?:```|~~~)[^\n]*$"
)
_HTML_COMMENT_RE = re.compile(r"(?s)<!--.*?-->")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_LINK_RE = re.compile(
    r"https?://github\.com/"
    r"(?P<uowner>[A-Za-z0-9_.-]+)/(?P<urepo>[A-Za-z0-9_.-]+)"
    r"/(?:issues|pull)/(?P<unumber>\d+)"
    r"|(?<![\w./-])(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"#(?P<number>\d+)"
)
_REF_PATTERN = (
    r"(?:"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+"
    r"|https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull)/\d+"
    r")"
)
_CLOSING_KEYWORD_RE = re.compile(
    r"(?i)\b(?:clos(?:e[sd]?)|fix(?:e[sd])?|resolv(?:e[sd]?))\b:?\s*"
    + _REF_PATTERN
)
_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9_.])@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
)


def _strip_fenced_and_comments(body: str) -> str:
    """Remove fenced code blocks and HTML comments from the body."""
    text = _FENCED_CODE_RE.sub("", body)
    return _HTML_COMMENT_RE.sub("", text)


def extract_cross_repo_links(body: str) -> list[tuple[str, str, int]]:
    """Return deduplicated cross-repo thread references preserving order."""
    text = _strip_fenced_and_comments(body)
    seen: set[tuple[str, str, int]] = set()
    links: list[tuple[str, str, int]] = []
    for match in _LINK_RE.finditer(text):
        if match.group("uowner"):
            key = (
                match.group("uowner"),
                match.group("urepo"),
                int(match.group("unumber")),
            )
        else:
            key = (
                match.group("owner"),
                match.group("repo"),
                int(match.group("number")),
            )
        if key not in seen:
            seen.add(key)
            links.append(key)
    return links


def find_closing_keyword_links(body: str) -> list[str]:
    """Return cross-repo references prefixed by a closing keyword."""
    text = _strip_fenced_and_comments(body)
    return [match.group(0).strip() for match in _CLOSING_KEYWORD_RE.finditer(text)]


def _find_unquoted_mentions(body: str) -> list[str]:
    """Return unquoted @username mentions, ignoring code spans and emails."""
    text = _strip_fenced_and_comments(body)
    text = _INLINE_CODE_RE.sub("", text)
    return [match.group(0) for match in _MENTION_RE.finditer(text)]


def check_github_thread(
    owner: str,
    repo: str,
    number: int,
    *,
    token: str | None = None,
    opener: Callable[..., Any] | None = None,
) -> tuple[bool, str]:
    """Verify a referenced issue/PR exists and is not locked via the REST API."""
    url = GITHUB_API_ISSUES_URL.format(owner=owner, repo=repo, number=number)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "verity-check-cross-refs",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=15) as response:
            status = getattr(response, "status", HTTP_OK)
            raw = response.read()
    except urllib.error.HTTPError as exc:
        return False, f"{owner}/{repo}#{number} returned HTTP {exc.code}"
    except (OSError, ValueError) as exc:
        return False, f"{owner}/{repo}#{number} could not be verified: {exc}"

    if status == HTTP_NOT_FOUND:
        return False, f"{owner}/{repo}#{number} returned HTTP {HTTP_NOT_FOUND}"
    payload = json.loads(raw.decode("utf-8"))
    if payload.get("locked") is True:
        return False, f"{owner}/{repo}#{number} is locked"
    return True, "ok"


def validate_pr_body(
    body: str,
    *,
    max_links: int = DEFAULT_MAX_LINKS,
    api_checker: Callable[[str, str, int], tuple[bool, str]] | None = None,
    offline: bool = False,
) -> tuple[bool, list[str]]:
    """Validate a PR body against the cross-repo thread linking guardrails."""
    errors: list[str] = []

    closing = find_closing_keyword_links(body)
    if closing:
        errors.append(
            "Cross-repo closing keywords are not allowed: " + ", ".join(closing)
        )

    mentions = _find_unquoted_mentions(body)
    if mentions:
        errors.append(
            "Unquoted @mention(s) found (quote with backticks): "
            + ", ".join(mentions)
        )

    links = extract_cross_repo_links(body)
    if len(links) > max_links:
        errors.append(
            f"Too many cross-repo links ({len(links)}); exceeds the cap "
            f"of max {max_links} per PR. Link only 1-to-1 relevant threads."
        )

    if not offline and links:
        checker = api_checker or check_github_thread
        for owner, repo, number in links:
            ok, reason = checker(owner, repo, number)
            if not ok:
                errors.append(reason)

    return (not errors, errors)


def _read_body(args: argparse.Namespace) -> str:
    if args.pr_body_env:
        return os.environ.get(args.pr_body_env, "")
    if args.pr_body_file:
        return Path(args.pr_body_file).read_text(encoding="utf-8")
    return sys.stdin.read()


def main(argv: list[str] | None = None) -> int:
    """Run the cross-repo reference validator."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pr-body-env", help="Environment variable holding the PR body"
    )
    parser.add_argument("--pr-body-file", help="File containing the PR body")
    parser.add_argument("--max-links", type=int, default=DEFAULT_MAX_LINKS)
    parser.add_argument(
        "--offline", action="store_true", help="Skip GitHub API existence checks"
    )
    args = parser.parse_args(argv)

    body = _read_body(args)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    api_checker = None
    if not args.offline:
        api_checker = partial(check_github_thread, token=token)

    ok, errors = validate_pr_body(
        body,
        max_links=args.max_links,
        api_checker=api_checker,
        offline=args.offline,
    )
    if ok:
        print("Cross-repo reference check passed.")
        return 0
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
