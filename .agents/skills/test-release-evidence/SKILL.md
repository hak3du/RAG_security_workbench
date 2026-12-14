---
name: test-release-evidence
description: Plan and run proportionate local tests and release checks, then produce reproducible evidence and an honest release assessment. Use before a release, after a fix, or when validating a security claim.
---

# Test and release evidence

## Objective
Turn engineering claims into reproducible, reviewable evidence while preserving the existing application and test environment.

## Before running commands
1. Read `AGENTS.md` and the relevant project documentation.
2. Inspect the current branch and working-tree state when operating in a local checkout.
3. Identify the active Python interpreter/environment and installed dependencies.
4. Inspect test configuration and available scripts before choosing commands.
5. Avoid destructive setup, dependency upgrades, environment recreation, or broad formatting unless explicitly authorized.

## Validation sequence
Run the narrowest useful checks first, then expand:
1. Syntax/compile validation for changed Python modules.
2. Focused tests for the changed behaviour.
3. Relevant regression tests.
4. Full test suite.
5. Configured static analysis, dependency audit, and security checks.
6. CLI smoke tests using synthetic/local fixtures.
7. Documentation-to-implementation consistency check.

Use the repository's actual supported commands. Do not assume a tool is installed or a script exists. Capture exit codes and meaningful output.

## Evidence requirements
For each check, record:
- Check name and purpose.
- Exact command.
- Environment/runtime version when relevant.
- Execution timestamp and commit identifier when available.
- Exit code.
- Passed, failed, skipped, or not run.
- Relevant sanitized output or artifact path.
- Known limitations.

Never include secrets, bearer tokens, HMAC keys, customer content, or sensitive retrieved text in evidence.

## Release decision
Use one of:
- **PASS** — all defined mandatory gates passed for the stated scope.
- **FAIL** — one or more mandatory gates failed.
- **BLOCKED** — required environment, authorization, dependency, or evidence is unavailable.
- **NOT ASSESSED** — the relevant check was not performed.

A PASS applies only to the checks and scope recorded. It is not a blanket security certification.

## Production-readiness separation
Report these dimensions independently:
- Functional correctness and regression coverage.
- Application security and threat coverage.
- Identity and authorization integration.
- Deployment and infrastructure hardening.
- Secrets and key management.
- Observability, alerting, and incident response.
- Availability, backup, recovery, and performance.
- Operational ownership, documentation, and change management.

Do not declare production-ready from unit-test success alone. List unresolved blockers and residual risks.

## Change discipline
- Do not modify source code unless implementation was explicitly requested.
- Keep fixes minimal and test them.
- Do not delete, rewrite, or bless baselines simply to obtain a green result.
- A human must review and approve security-sensitive baseline changes.
- Finish with a concise evidence summary and the next highest-value action.
