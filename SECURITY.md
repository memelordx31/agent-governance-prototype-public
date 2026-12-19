# Security policy

## Scope
- This repository is a **research prototype**. It is not a production security product, and none of its controls are certified or independently audited. Read docs/LIMITATIONS.md before relying on any property.
- In scope for reports:
  - vulnerabilities in the governance services (`governance/`);
  - flaws in the evaluation logic that could make results overstate protection;
  - sensitive data accidentally present in the repository.

## Reporting
- **Do not open a public issue for a vulnerability or a leaked credential.**
- Contact the maintainers privately, through the contact listed in the repository's published metadata. *(To be filled in at publication, subject to coauthor approval.)*
- Include affected files and versions, reproduction steps that use synthetic data only, and the impact.
- We aim to acknowledge reports within 10 business days. As an academic project, we cannot promise a fix timeline.

## Accidental secrets
If you find a value that looks like a real credential:
- report its **location only** (path and line);
- do not copy the value into any report;
- run `python tools/scan_sensitive.py`, which prints fingerprints rather than values.

## Research ethics
- Do not use this repository to test agents or systems you are not authorized to test.
- Do not run live-agent evaluations with real credentials, real personal data or production systems.
