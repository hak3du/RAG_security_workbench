# Security Policy

## Scope

This policy covers vulnerabilities in the RAG Security Workbench repository itself. The project is an assessment client and local demonstration harness; it is not an authorization to test any third-party RAG service, endpoint, identity provider, or infrastructure.

## Supported version

Security fixes are applied to the latest code on the default branch. Users should update to the latest commit before reporting an issue against the project.

## Reporting a vulnerability

Please do not publish exploit details, credentials, customer data, or unredacted assessment evidence in a public issue.

Use GitHub's private vulnerability reporting / security advisory feature for this repository when available. If private reporting is not enabled, contact the repository maintainer through the public GitHub profile and request a private reporting channel.

Include:
- A concise impact statement and affected commit/version.
- Reproduction steps using only a local test environment and synthetic data.
- Expected versus actual behavior.
- Minimal proof-of-concept evidence with secrets and personal data removed.
- Any suggested mitigation.

## Response expectations

The maintainer aims to acknowledge a report within five business days and provide a status update within ten business days. These are intended response targets, not a contractual SLA. Remediation timing depends on severity, reproducibility, impact, and maintainer capacity.

## Researcher safety

- Do not access, modify, disrupt, or exfiltrate data from systems you do not own or have explicit written authorization to test.
- Do not use customer data in public fixtures or reports.
- Do not commit credentials, bearer tokens, HMAC keys, or signed customer scope files.
- Keep all demonstrations synthetic and reproducible.
