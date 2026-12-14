# Public release evidence ledger

**Project:** RAG Security Workbench  
**Release candidate:** `3dd92f4`  
**Branch:** `operation-offer/release-1-assessment-demo`  
**Recorded:** 2026-12-14  
**Validation environment:** Windows PowerShell, Python 3.13.7

This ledger separates results actually observed from checks that have not yet completed. It is intentionally conservative: a local synthetic pass is not a customer assessment, and a configured workflow is not a successful hosted build.

## Local release pipeline — observed pass

The repository owner ran `.\bootstrap.ps1` at commit `3dd92f4` and supplied the following terminal result:

| Gate | Observed result |
|---|---|
| Dependency installation | PASS |
| Python compilation | PASS |
| Full regression suite | PASS — 32 tests |
| Nine-case hardened HTTP assessment | PASS — 9 cases, zero findings, severity gate passed |
| Vulnerable-to-hardened demonstration | PASS |
| Bandit static scan | PASS |
| pip-audit dependency scan | PASS — no known vulnerabilities reported |
| Overall local release pipeline | **ALL GATES PASSED** |

The vulnerable demonstration reproduced six configured synthetic findings before remediation: marketing access to finance data, cross-tenant access, guest access to finance data, unapproved poisoned-source retrieval, unclassified fixture data, and stale entitlement. The same assessment then passed against the hardened synthetic reference target with zero findings.

These results apply to the repository's fictional fixtures and loopback reference target. They are not evidence of a customer vulnerability, production deployment, or independent security certification.

## Hosted GitHub Actions — unresolved

- Workflow: **RAG Security Regression Gate**
- Run: [49289812745](https://github.com/hak3du/RAG_security_workbench/actions/runs/49289812745)
- Commit: `3dd92f4`
- Reported conclusion: **failure**
- GitHub job response contained no executed step records; a follow-up step query returned an empty list.

The available run metadata does not establish the root cause. No hosted test, SAST, dependency-audit, or evidence-artifact result is claimed for this run. The hosted workflow must complete with inspectable step results before the hosted CI gate can be marked green.

## Generated evidence

A successful local run writes detailed machine-readable and reviewer-readable outputs under:

- `reports/ci/` — nine-case hardened HTTP assessment, severity-gate inputs and structured evidence.
- `reports/demo/vulnerable/` — synthetic pre-remediation findings and evidence.
- `reports/demo/hardened/` — post-remediation results and evidence.
- `reports/demo/attack-to-fix-summary.md` and `reports/demo/attack-to-fix-summary.json` — consolidated before/after comparison.

The GitHub Actions workflow is configured to upload these directories as a run artifact, including on failure. The referenced hosted run did not expose executed steps, so no hosted artifact is claimed. Before publishing raw reports from a local run, inspect them for secrets, environment-specific paths, personal data, and sensitive query/source metadata.

## Reproduction

From the repository root on Windows PowerShell:

```powershell
.\bootstrap.ps1
```

The canonical release script stops at the first failed gate. Record the full terminal output, commit SHA, Python version, and operating system alongside any future result. Do not edit or hand-author generated test reports to make a gate appear green.

## Reviewer interpretation

What this evidence supports:
- The local release pipeline completed successfully at the stated commit.
- The configured synthetic vulnerabilities were reproduced before remediation.
- The same configured assessment passed against the hardened reference target.
- The regression, static-analysis, and dependency-audit gates passed in that local run.

What it does not support:
- A production-ready or deployed RAG service.
- A customer security assessment or independently verified customer finding.
- Comprehensive protection against prompt injection, data exfiltration, or every RAG authorization failure.
- A green GitHub-hosted CI run.
- Independent third-party validation.

Reviewers are invited to inspect the source, test definitions, threat model, report-generation logic, and release workflow. Corrections and reproducible counterexamples are welcome.
