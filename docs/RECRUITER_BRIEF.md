# RAG Security Workbench — Engineering Brief

## Executive overview

RAG Security Workbench is a Python-based security assessment harness for testing authorization and retrieval boundaries in retrieval-augmented generation (RAG) applications. It is designed to make selected RAG security failures reproducible, observable, and retestable rather than relying on informal manual review.

The central security question is: **can an authenticated user retrieve a document that their tenant, role, entitlement, or source-approval state should prohibit?**

## Security capabilities

- **Scoped assessment execution:** a customer-controlled HMAC-SHA256 scope binds the exact endpoint, expiry, allowed test IDs, and maximum request count.
- **Identity-aware testing:** each configured test identity uses a distinct bearer credential. The reference service resolves credentials to server-side principals and ignores caller-supplied identity claims.
- **Authorization test matrix:** positive and negative controls cover tenant boundaries, role boundaries, approved-source state, revoked credentials, and stale entitlements.
- **HTTP connector safeguards:** redirects are refused, non-loopback HTTP is rejected, response size and request duration are bounded, and response chunks are schema-checked.
- **Evidence minimization:** assessment evidence records metadata, identifiers, hashes, decisions, and provenance rather than returned document text.
- **Telemetry:** request identifiers, model and policy versions, latency, content hashes, and optional keyed identity pseudonyms support traceability without writing raw prompts or retrieved content.
- **Retesting:** stable finding fingerprints and baseline comparison distinguish new findings from resolved findings.
- **Reporting:** JSON, Markdown, CSV, JSONL evidence, severity metrics, and a consolidated vulnerable-versus-hardened demonstration summary.
- **Security automation:** regression tests, a nine-case HTTP assessment, severity gate, Bandit scan, dependency audit, and a one-command local release pipeline.

## Architecture at a glance

```mermaid
flowchart LR
    A[Assessment configuration] --> B[Signed scope verification]
    B --> C[Per-identity bearer credentials]
    C --> D[Bounded HTTP assessment adapter]
    D --> E[Authorized RAG query endpoint]
    E --> F[Chunk IDs + provenance + telemetry]
    F --> G[Expected / forbidden result analysis]
    G --> H[Findings + severity gate]
    H --> I[JSON / Markdown / CSV / JSONL evidence]
    I --> J[Baseline comparison and retest]
```

The reference target is a local synthetic implementation used to exercise the HTTP contract. The assessment adapter is designed to call an existing authorized RAG query endpoint; the repository does not deploy a production RAG service.

## Reproducible demonstration

From the repository root on Windows PowerShell:

```powershell
.\bootstrap.ps1
```

The canonical pipeline installs dependencies, compiles Python modules, runs the regression suite, executes the nine-case hardened HTTP assessment, runs the vulnerable-to-hardened attack-to-fix demonstration, performs Bandit analysis, and audits dependencies.

The attack-to-fix run produces:

- `reports/demo/vulnerable/live-assessment.md` — findings observed against the deliberately vulnerable synthetic target.
- `reports/demo/hardened/live-assessment.md` — result against the hardened synthetic target.
- `reports/demo/vulnerable/evidence.jsonl` and `reports/demo/hardened/evidence.jsonl` — metadata-only evidence records.
- `reports/demo/attack-to-fix-summary.md` — consolidated before/after explanation.
- `reports/demo/attack-to-fix-summary.json` — machine-readable comparison.

The demonstration requires the configured cross-tenant, cross-role, and unapproved-source failures to be reproduced before remediation. It then requires the identical assessment matrix to pass after remediation.

## Engineering decisions

1. **Authorization precedes context construction.** A model must not receive content that the authenticated principal is not entitled to retrieve.
2. **Identity is server-authoritative.** Caller-supplied request-body claims are not trusted as proof of identity or entitlement.
3. **Scope is explicit and bounded.** The connector verifies an endpoint-bound, expiring, request-limited signed scope before assessment.
4. **Evidence is minimized.** Raw retrieved text is excluded from assessment evidence; identifiers and hashes preserve investigation value.
5. **Detection and enforcement are separate.** Heuristics and findings support investigation; authorization is enforced by the target retrieval layer.
6. **A finding must be retestable.** Stable fingerprints and baseline comparison support remediation verification and regression detection.

## Technology

Python, HTTP/JSON, PyYAML, pytest, HMAC-SHA256, OAuth 2.0 token introspection (RFC 7662 adapter), JSONL, structured JSON/Markdown/CSV reporting, GitHub Actions, Bandit, and pip-audit.

## Scope and honest limitations

This repository demonstrates a bounded assessment workflow against synthetic fixtures and a local reference target. It does not claim production certification or a completed customer engagement. The reference target uses deterministic lexical retrieval, not a production vector database or external LLM. A live OAuth provider connection, production model and vector-store integration, target-side telemetry correlation, immutable audit storage, and an authorized customer staging assessment remain separate validation steps.

A passing local run proves only the configured tests against the observed target behavior. It does not prove that untested RAG architectures or controls are secure.

## Relevant roles

The project provides inspectable evidence relevant to Python Security Engineering, Application Security, Product Security, AI Application Security, and Security Automation Engineering.
