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

## Upstream OSV feed assets (`mcp-vulnerabilities` `v1.8.40`)

For OSV.dev and downstream consumer onboarding, reference the published release
assets from `https://github.com/JMartynov/mcp-vulnerabilities/releases/tag/v1.8.40`
(verified 2026-12-29):

- `all.zip` — 1,866,900 bytes; per-record OSV v1.6.0 JSON archive (matches the
  `all.zip` compatibility alias emitted by `scripts/package_osv_feed.py`, alongside
  `osv-records.zip` and `mcp-vulnerabilities-osv.zip`).
- `manifest.json` — 499 bytes; feed metadata (`count`, `updated`, `sha256`).
- `vulnerabilities.json.gz` — 708,675 bytes; gzip-compressed consolidated
  vulnerability dataset.
- `SHA256SUMS.txt` — 262 bytes; SHA-256 checksums covering the release assets (note:
  `scripts/package_osv_feed.py` writes `SHA256SUMS` for local packaging bundles).

The release also publishes `.sigstore.json` Sigstore attestation bundles alongside
`manifest.json`, `vulnerabilities.json.gz`, `provenance.txt`,
`mcp_catalog_index.json`, and the per-package artifacts, so consumers can verify
provenance before ingesting the feed offline.

## External submission tracking (verified 2026-12-29)

Fill in a row only after the corresponding submission outcome has been verified;
never populate placeholder entries with unverified URLs.

| Target | Status | Verified endpoint / outcome |
| --- | --- | --- |
| `punkpeye/awesome-mcp-servers` | Blocked on Glama listing (manual owner step) | Requires a mandatory Glama backlink (`https://glama.ai/mcp/servers/...`); no Verity listing exists yet — only the unrelated `VerityMCP` entry |
| `wong2/awesome-mcp-servers` | Redirected to web form (PRs disabled) | GitHub pull requests are auto-closed via `superbrothers/close-pull-request@v3`; submit through `https://mcpservers.org/submit` |
| OSV.dev feed registration (`mcp-vulnerabilities` `v1.8.40` `all.zip`) | Not planned upstream; GHSA pivot | `google/osv.dev` closes independent third-party MCP feed requests as `NOT_PLANNED` / `DUPLICATE` (`#6111`, `#6213`, `#6269`); authoritative advisories go to `github/advisory-database` (`GHSA`) |

### Glama and `punkpeye/awesome-mcp-servers` checklist

1. Submit `https://github.com/JMartynov/verityredteam-free` on `https://glama.ai/mcp/servers`.
2. Add the Glama backlink badge to `README.md` once the listing is live.
3. Open a single alphabetical pull request under **Security** using the entry
   template above.

Glama and `mcpservers.org` accept web-form submissions only, so these steps stay a
manual owner action; neither directory accepts a GitHub pull request for an
un-listed project today.

### OSV.dev pivot to `github/advisory-database` (`GHSA`)

`google/osv.dev` does not accept independent third-party MCP feed manifests. Its
maintainers close such requests as `NOT_PLANNED` or `DUPLICATE` and direct
contributors to `github/advisory-database`, where `GHSA` advisories flow into
OSV.dev automatically. Publish authoritative package advisories as `GHSA` entries
there and track the open upstream schema proposal `ossf/osv-schema#568` for any
future native MCP feed support.
