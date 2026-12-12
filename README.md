# RAG Security Workbench

**An evidence-led security review harness for retrieval-augmented generation (RAG) systems.**

This project examines a critical RAG security boundary: which documents are allowed to enter a user's model context, and what evidence exists when a source is suspicious or removed from service?

It provides a locally reproducible assessment of document-level authorization, tenant isolation, fail-closed retrieval, source triage, quarantine, provenance, and audit events. The dataset is fictional; the controls are exercised by executable tests rather than presented as claims about a live customer environment.

> **Scope:** This is a local security review harness, not a production RAG service, real identity provider, vector database, external LLM integration, or comprehensive prompt-injection detector. Its offline answer adapter is deterministic.

## What it demonstrates

| Security concern | Implemented control | Evidence in this repository |
|---|---|---|
| Cross-tenant disclosure | Tenant boundary enforced during authorization | Regression test for cross-tenant isolation |
| Restricted information in model context | Classification policy checked before context reaches the adapter | Test verifies restricted document IDs do not reach the adapter |
| Unapproved sources | Approval gate and reviewer triage | Test verifies unapproved content is flagged and not retrieved |
| Suspicious source handling | Quarantine excludes a source; restore is an explicit audited action | Quarantine/restore regression test |
| Retrieval traceability | Source document ID and version accompany permitted results | Retrieval provenance test |
| Missing identity | Authorization fails closed when principal is absent | Missing-principal regression test |

The key design principle is **authorize before context construction**. A downstream model should never be relied upon to repair an access-control decision that should have been enforced by the retrieval layer.

## Architecture and request flow

```mermaid
flowchart TD
    A[User query + simulated principal] --> B[Identity fixture lookup]
    B --> C{Principal resolved?}
    C -- No --> D[Fail closed]
    C -- Yes --> E[Document retrieval]
    E --> F[Tenant / classification / approval / quarantine checks]
    F --> G{Authorized sources?}
    G -- No --> H[No-authorized-source result]
    G -- Yes --> I[Provenance-bearing context]
    I --> J[Deterministic offline answer adapter]
    J --> K[Answer + source IDs and versions]
    L[Imported JSONL] --> E
    M[Review heuristics] --> N[Human review queue]
    N --> O[Quarantine / restore]
    O --> P[Audit events]
    P --> Q[JSON security report]
```

The review heuristics are deliberately separate from authorization. They help prioritize suspicious or unapproved material; they are not proof of malicious intent and do not replace access-control enforcement.

## Quick start

Requirements: Python 3.10+.

**Windows PowerShell**
```powershell
.\bootstrap.ps1
```

**macOS / Linux**
```bash
bash bootstrap.sh
```

The bootstrap scripts install the development test dependency, run the regression suite, and proceed to the demo only if verification succeeds.

## Run the review workflow

```bash
# Load the fictional demonstration dataset and run the demo
python -m app.cli demo

# Query as a simulated user
python -m app.cli query --as-user alice "employee leave policy"

# Inspect suspicious and unapproved sources
python -m app.cli review

# Quarantine a source under review
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "source under investigation"

# Restore it after review
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"

# Export an evidence-oriented JSON report
python -m app.cli report --out reports/security-review.json
```

Run tests independently:
```bash
python -m pytest
```

For the complete reviewer sequence and expected observations, see [the reviewer guide](docs/REVIEWER_GUIDE.md) and [the demo walkthrough](docs/DEMO_WALKTHROUGH.md).

## Repository map

- `app/` — authorization, retrieval, answer handling, review, quarantine, reporting, and CLI.
- `adapters/` — JSONL document importer and deterministic offline answer adapter.
- `fixtures/` — fictional documents and simulated user identities.
- `tests/` — executable security and regression checks.
- `docs/THREAT_MODEL.md` — assets, trust boundaries, threats, and production gaps.
- `docs/FINDINGS.md` — observed test evidence and business-risk translation.
- `docs/REVIEWER_GUIDE.md` — setup, assessment workflow, and data format.
- `docs/DEMO_WALKTHROUGH.md` — concise presentation script.

## Engineering decisions worth reviewing

1. **Policy enforcement belongs before model context assembly.** Unauthorized content should not be passed downstream and then filtered by generated text.
2. **Fail closed on missing identity.** A missing principal is not treated as a permissive default.
3. **Approval and quarantine are retrieval controls.** A source that is unapproved or quarantined is excluded from permitted retrieval.
4. **Provenance is part of the result.** Source IDs and versions make it possible to inspect where an answer's evidence came from.
5. **Detection is not authorization.** Heuristic review flags support human triage; they are neither complete nor conclusive.
6. **Reports separate observations from unknowns.** The report does not fabricate production exposure, CVEs, financial loss, or tests that were not run.

## Limitations and production integration requirements

This implementation is intentionally bounded. It does **not** establish production readiness.

- **Identity:** local fixture users are simulated identities, not authenticated principals. Production needs trusted authentication and authoritative entitlement resolution.
- **Storage:** the JSON store is local and single-user; it is not designed for concurrent writers, distributed consistency, or production retention.
- **Retrieval infrastructure:** no external vector database, embedding service, or multi-tenant index is integrated or tested.
- **Model integration:** the adapter is deterministic and offline; no external LLM, production prompt assembly, or model-side behavior is assessed.
- **Detection:** suspicious-content patterns are incomplete. A flag is not proof of attack; no flag is not proof of safety.
- **Audit and operations:** production requires protected/immutable audit storage, monitoring, key management, deployment hardening, and operational response procedures.
- **Tool use:** no tool execution is implemented. Retrieved text must remain untrusted and must never grant capabilities or override system policy.

A production engagement should validate these controls against the target identity provider, retrieval stack, model integration, storage layer, and deployment architecture—not assume this local harness certifies them.

## Project purpose

The workbench is designed to make RAG security review concrete and repeatable: define the trust boundary, exercise failure cases, capture provenance, and produce evidence that a reviewer can inspect. Its value is the testable security workflow and explicit scope, not a claim that a fictional demo is equivalent to a production penetration test.
