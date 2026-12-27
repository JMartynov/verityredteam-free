# Disclosure Templates

Factual, mention-safe templates for coordinated disclosure. Replace the
`<...>` placeholders with concrete values. Do **not** include raw handles;
reference roles (for example `maintainer`, `release-manager`) instead.

## 1. Private Vulnerability Reporting (PVR) Template

```
Subject: Private security report for <project> <version>

Summary:
<one-paragraph description of the issue>

Affected component:
<repository / package / file path>

Impact:
<confidentiality, integrity, availability, or supply-chain impact>

Proposed disclosure date:
<YYYY-MM-DD, respecting the 90-day default embargo>

Embargo state: <pending-triage | embargoed>
Human reviewer: <role, not a handle>
PVR preflight: SECURITY.md present = <yes/no>; PVR enabled = <yes/no>
```

## 2. Embargo Notice Template

```
Embargo notice

Advisory ID: <ID>
Embargo state: embargoed
Embargo start: <YYYY-MM-DD>
Embargo end: <YYYY-MM-DD>
Coordinated parties: <roles / organizations>

The details in this notice must not be published before the embargo end date
unless a recorded human review sign-off authorizes earlier disclosure.
```

## 3. Upstream Metadata Issue Template

```
Title: [Security] Coordinate disclosure for <advisory ID>

Body:
- Advisory reference: <ID>
- Affected versions: <versions>
- Fixed version (if known): <version>
- Embargo state: <embargoed | metadata-issue-opened>
- Human reviewer: <role>
- PVR preflight: SECURITY.md present = <yes/no>; PVR enabled = <yes/no>

Requested action: acknowledge receipt privately via the repository security
advisory channel; do not publish exploit details before the embargo end date.
```
