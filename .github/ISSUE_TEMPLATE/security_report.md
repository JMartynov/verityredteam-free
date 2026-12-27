---
name: Security Report
about: Report a vulnerability privately; do not publish exploit details in a public issue
title: "[Security] "
labels: security
---

## Please use Private Vulnerability Reporting

If you are reporting an unpatched vulnerability in this project, **do not post
exploit details in a public issue**. Instead, use GitHub Private Vulnerability
Reporting (PVR) via the repository Security tab, as described in `SECURITY.md`.

This issue template is intended for **coordinated disclosure metadata only**.

## Disclosure / Metadata Preflight Checklist

- [ ] `SECURITY.md` exists in the target repository.
- [ ] Private Vulnerability Reporting is enabled for the target repository.
- [ ] A named human reviewer (`human_reviewed_by`) has signed off.
- [ ] `scripts/check_embargo.py` accepts the transition into `disclosed` or
      `metadata-issue-opened`.
- [ ] No raw handles appear in this issue; reference roles instead.

## Advisory Reference

- Advisory ID:
- Affected versions:
- Fixed version (if known):
- Embargo state: `<pending-triage | embargoed | disclosed | metadata-issue-opened>`
- Requested disclosure date: `<YYYY-MM-DD>`
