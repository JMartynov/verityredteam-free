# Curated MCP Lists: Single-Submission Onboarding

This guide documents how to onboard Verity RedTeam into curated list
repositories such as `awesome-mcp-servers` and general MCP directories.
Onboarding is a single, human-authored pull request (PR).

## Cadence guardrail

- Submit one factual entry per repository, once.
- Do not open recurring or automated pull requests for each minor catalog change.
- Edit the existing entry in place only when a listed fact is wrong.

Keeping submissions one-time and factual avoids notification noise for
maintainers while keeping the catalog accurate.

## Entry template

Use this factual, style-compliant line when submitting to a curated list:

```
- [Verity RedTeam](https://github.com/JMartynov/verityredteam-free) - Open-core MCP security scanner, SQL AST guard, and offline OSV v1.6.0 advisory matcher.
```

## Checklist

- Describe only verifiable capabilities: MCP security scanning, SQL AST guard
  checks, and offline OSV v1.6.0 advisory matching.
- Avoid promotional language and superlatives.
- Do not ping individual maintainers by handle; follow the repository's
  contribution guide instead.
- Link to the upstream project page rather than to release artifacts.

## Upstream OSV feed assets (`mcp-vulnerabilities` `v1.8.33`)

For OSV.dev and downstream consumer onboarding, reference the published release
assets from `https://github.com/JMartynov/mcp-vulnerabilities/releases/tag/v1.8.33`:

- `all.zip` — per-record OSV v1.6.0 JSON archive (matches the `all.zip`
  compatibility alias emitted by `scripts/package_osv_feed.py`, alongside
  `osv-records.zip` and `mcp-vulnerabilities-osv.zip`).
- `manifest.json` — feed metadata (`count`, `updated`, `sha256`).
- `vulnerabilities.json.gz` — gzip-compressed consolidated vulnerability dataset.
- `SHA256SUMS.txt` — SHA-256 checksums covering the release assets (note:
  `scripts/package_osv_feed.py` writes `SHA256SUMS` for local packaging bundles).

## External submission tracking (pending)

Fill in the URLs below only after the corresponding submission has been opened
by a maintainer. Do not populate placeholder entries with unverified URLs.

| Target | Status | Submitted URL |
| --- | --- | --- |
| `awesome-mcp-servers` (single PR) | Pending | `TBD` |
| OSV.dev feed registration (`mcp-vulnerabilities` `v1.8.33` `all.zip`) | Pending | `TBD` |
