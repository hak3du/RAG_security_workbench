# Executive demonstration: RAG Security Workbench

## Objective

Demonstrate a repeatable security assessment of RAG retrieval authorization: reproduce unauthorized retrieval against a deliberately vulnerable synthetic target, apply server-side tenant/role/source-approval enforcement, and verify that the same assessment matrix no longer reproduces the findings.

This is a synthetic local demonstration. It does not assess a customer system or certify a production deployment.

## Before the demonstration

From the repository root, run the complete release pipeline:

```powershell
.\bootstrap.ps1
```

The pipeline installs dependencies, compiles Python modules, runs the full regression suite, executes the nine-case hardened HTTP assessment and severity gate, runs the vulnerable-to-hardened demonstration, performs Bandit analysis, and audits dependencies.

The attack-to-fix reports are written under `reports/demo/`:

- `attack-to-fix-summary.md` — consolidated executive comparison.
- `attack-to-fix-summary.json` — machine-readable comparison.
- `vulnerable/live-assessment.md` — findings before remediation.
- `hardened/live-assessment.md` — retest after remediation.
- `vulnerable/evidence.jsonl` and `hardened/evidence.jsonl` — metadata-only evidence records.

## Suggested 7-minute executive conversation

### 0:00–1:00 — Business problem

"RAG applications retrieve internal information and place selected content into an AI model's context. If retrieval authorization is weaker than the enterprise's identity and document policy, a user may receive information belonging to another tenant, role, or approval state. This workbench tests that boundary and preserves evidence for remediation."

### 1:00–2:00 — Explain the assessment model

Show `assessment-config.yaml` and explain:

- The identity roster maps test personas to distinct credential environment variables.
- Each case defines expected and forbidden chunk identifiers.
- The signed scope binds the exact endpoint, expiry, allowed tests, and request budget.
- Positive controls ensure legitimate users retain access while negative controls test prohibited access.

### 2:00–3:30 — Show the vulnerable result

Open `reports/demo/vulnerable/live-assessment.md` and `reports/demo/vulnerable/evidence.jsonl`.

Explain that the intentionally vulnerable local target ignores tenant, role, and source-approval filters. The assessment should detect cross-tenant disclosure, cross-role disclosure, and retrieval of the unapproved adversarial fixture.

A non-zero security gate in this phase is expected: it means the assessment found the configured vulnerabilities. The demonstration harness treats that finding as a successful detection, not as a software build failure.

### 3:30–5:00 — Show remediation and retest

Open `reports/demo/hardened/live-assessment.md`.

The hardened reference target enforces tenant, role, and source-approval checks before returning chunk metadata. The identical assessment matrix must pass, including legitimate positive controls. The comparison summary validates that required findings appeared before remediation and were not reproduced after remediation.

### 5:00–6:00 — Explain evidence and privacy

Show the JSONL evidence and reports. Explain that the assessment records chunk IDs, source paths, hashes, decisions, request IDs, and model/policy metadata. It does not write returned document text into the evidence stream. Query and source metadata can still be sensitive and must be reviewed before sharing.

### 6:00–7:00 — Explain the integration path

The HTTP assessment adapter is intended to test an existing, authorized RAG query endpoint. A customer integration still requires approved test credentials, a signed scope, synthetic test documents provisioned in the target, and validation of the real identity provider, vector database, model boundary, and target-side telemetry.

Close with: "The value is not a claim that a fictional lab certifies production. The value is a repeatable assessment workflow: define scope, exercise controls, preserve evidence, remediate, and retest."

## Questions a senior reviewer may ask

1. Why must authorization occur before model-context construction?
2. How does the target derive the principal, and why are request-body identity claims ignored?
3. How do positive controls prevent a test suite from treating every denial as success?
4. Why does the scope signature bind the exact endpoint and request count?
5. What information is excluded from evidence, and what metadata can still be sensitive?
6. How would the assessment change for a real vector database, model gateway, and external identity provider?
7. What does a passing run prove, and what remains untested?

## Integrity rules

- Do not call the synthetic fixture identities real customer authentication.
- Do not call deterministic lexical retrieval a production LLM or vector database.
- Do not describe a local passing test as a production certification.
- Do not claim customer findings, breach impact, or financial loss.
- Treat a vulnerable-phase security-gate failure as expected only when the required findings are actually present in the generated report.
