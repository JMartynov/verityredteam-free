# Security Policy

## Supported Versions

Security fixes are applied to the latest released minor line. Older lines may
receive fixes at the maintainers' discretion.

## Reporting a Vulnerability

Use GitHub **Private Vulnerability Reporting (PVR)** on this repository to
report a vulnerability privately. Do **not** open a public issue that includes
exploit details, proof-of-concept code, or affected upstream metadata.

## Private Vulnerability Reporting (PVR) Preflight

Before any upstream disclosure artifact (advisory, metadata issue, or embargo
notice) is finalized, complete the following preflight:

1. Confirm this `SECURITY.md` exists in the target repository.
2. Confirm GitHub Private Vulnerability Reporting is enabled for the repository
   (`Settings -> Security -> Private vulnerability reporting`).
3. Confirm a named human reviewer has signed off on the disclosure decision
   (`human_reviewed_by` in the embargo record).
4. Confirm `scripts/check_embargo.py` accepts the transition into `disclosed`
   or `metadata-issue-opened`.

## Embargo Windows

| Situation | Default embargo |
| :--- | :--- |
| Standard coordinated disclosure | 90 days from acknowledgement |
| Active exploitation observed | Expedited, coordinated with affected parties |
| No upstream maintainer response | Escalate after 45 days, disclose after 90 days |

Embargo windows may be shortened only with an explicit, recorded human review
sign-off. The deterministic validator `scripts/check_embargo.py` rejects any
transition into `disclosed` or `metadata-issue-opened` that skips this gate.

## Non-Retaliation and Safe Harbor

Good-faith security research that follows this policy will not be pursued or
met with retaliation. Do not access data that is not yours, degrade service,
or pivot beyond the scope of a targeted proof of concept.

## Contact Channels

- GitHub Private Vulnerability Reporting (preferred)
- Repository security advisory draft via the GitHub Security tab

Reference roles (for example `maintainer`, `release-manager`) in public
artifacts rather than raw handles.
