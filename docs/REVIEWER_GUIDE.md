# Reviewer guide

This guide provides a repeatable path for inspecting the RAG Security Workbench. It uses fictional data and simulated identities. Run it locally; do not load documents unless you are authorized to assess them.

## 1. Environment setup

Requirements: Python 3.10+.

**Windows PowerShell**
```powershell
.\bootstrap.ps1
```

**macOS / Linux**
```bash
bash bootstrap.sh
```

The Windows and Unix bootstrap scripts invoke the canonical release pipeline. It installs project and test dependencies, compiles the code, runs the full regression suite, executes the nine-case hardened HTTP assessment and severity gate, runs the vulnerable-to-hardened attack-to-fix demonstration, performs Bandit analysis, and audits dependencies. The pipeline stops at the first failed gate.

To run the tests directly:
```bash
python -m pytest
```

## 2. Understand the trust boundary

Read [the threat model](THREAT_MODEL.md) before interpreting results. In particular:

- Fixture users are not authenticated identities.
- Authorization is expected to happen before content is projected into context for the answer adapter.
- Retrieved document text is untrusted input.
- Review heuristics are triage signals, not proof of malicious intent or a substitute for authorization.

## 3. Execute the demonstration

Start with a clean demo state:
```bash
python -m app.cli demo
```

Then query as the simulated users:
```bash
python -m app.cli query --as-user alice "employee leave policy"
python -m app.cli query --as-user bob "finance budget planning"
```

Inspect the review queue:
```bash
python -m app.cli review
```

Review the output for the distinction between:
- A permitted retrieval with source provenance.
- A query for which no authorized source is available.
- A suspicious or unapproved source that requires human review.

The offline adapter returns deterministic excerpts. It is not a language model and does not establish how a production LLM would behave.

## 4. Exercise quarantine and restore

Use a source from the fictional demo dataset:
```bash
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "source under investigation"
python -m app.cli query --as-user alice "employee leave policy"
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"
python -m app.cli query --as-user alice "employee leave policy"
```

Inspect the behavior and audit events. The expected security property is that quarantined content is excluded from retrieval and that the state transition is recorded. The regression suite includes a dedicated quarantine/restore test.

## 5. Generate and inspect the report

```bash
python -m app.cli report --out reports/security-review.json
```

Inspect the JSON report for:
- Inventory metadata and source provenance.
- Observed heuristic findings.
- Quarantine/restore audit events, if those actions were performed in the current demo state.
- Explicitly untested risks and recommendations.

An empty `audit_events` array is expected when no quarantine or restore action has been performed. It is not evidence that the audit mechanism is absent.

## 6. Import an authorized JSONL dataset

The importer accepts UTF-8 JSONL: one JSON object per line. Required fields:

| Field | Meaning |
|---|---|
| `document_id` | Unique local document identifier |
| `tenant_id` | Tenant boundary label |
| `owner` | Document owner or business function |
| `classification` | Classification used by policy |
| `version` | Source version |
| `approved` | Approval state (`true` or `false`) |
| `content` | Document text |

Example:
```json
{"document_id":"ACME-POL-01","tenant_id":"acme","owner":"hr","classification":"internal","version":"1","approved":true,"content":"Fictional policy text."}
```

Import:
```bash
python -m app.cli import path/to/approved-documents.jsonl
```

Use only data you are authorized to assess. IDs must be unique in the local store. The example is fictional; do not treat it as a production schema or a complete data-governance policy.

## 7. Test-to-control review map

Use the named regression tests as the executable evidence trail:

| Control | Regression test |
|---|---|
| Cross-tenant isolation | `test_cross_tenant_isolation` |
| Restricted content excluded before adapter handoff | `test_restricted_text_never_reaches_model_adapter` |
| Unapproved source flagged and excluded | `test_unapproved_document_flagged_but_not_retrieved` |
| Quarantine exclusion and audited restore | `test_quarantine_removes_and_restore_is_audited` |
| Retrieval provenance | `test_permitted_user_retrieves_relevant_source` |
| Missing principal fails closed | `test_missing_principal_fails_closed` |

Run `python -m pytest` to execute the suite. A passing local test suite demonstrates the covered behavior in this harness; it does not certify a deployed RAG platform.

## 8. Reviewer questions

1. Where is the authorization decision made relative to context construction?
2. Can a caller choose another tenant by changing a query parameter or fixture identity?
3. What happens when the principal cannot be resolved?
4. Does the answer adapter receive restricted document content or only permitted context?
5. Can a quarantined source re-enter retrieval without an explicit restore?
6. Can an answer be traced to source IDs and versions?
7. Which controls depend on local fixtures and therefore need independent production validation?

## 9. Production gaps to validate separately

Trusted authentication, authoritative entitlement synchronization, concurrent/distributed index consistency, vector database isolation, real model prompt construction, tool execution, immutable audit storage, key management, encryption at rest, monitoring, and deployment hardening are not implemented here. They must be designed and tested in the target environment.


## 10. Inspect the live HTTP attack-to-fix evidence

Run the complete pipeline, or execute the isolated demonstration:

```bash
python scripts/demo_attack_to_fix.py
```

The demonstration must reproduce the required cross-tenant, cross-role, and unapproved-source findings against the deliberately vulnerable loopback target. It then runs the same nine-case matrix against the hardened target and requires a clean result.

Inspect:
- `reports/demo/attack-to-fix-summary.md`
- `reports/demo/attack-to-fix-summary.json`
- `reports/demo/vulnerable/live-assessment.md`
- `reports/demo/hardened/live-assessment.md`
- The corresponding JSONL evidence files.

The vulnerable phase intentionally returns a failing security assessment. The orchestration script interprets that as successful detection only when the required finding IDs are present. A software exception, missing report, absent finding, or failing hardened phase fails the demonstration.
