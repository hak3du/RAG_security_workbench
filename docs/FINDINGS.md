# Findings and risk translation

## Assessment context

This repository uses fictional documents, simulated identities, a local JSON store, and a deterministic offline answer adapter. The observations below describe behavior exercised in this harness. They are **not findings from a customer environment**, a production penetration test, or evidence of a live breach.

## Observed control evidence

| Security scenario | Evidence exercised in the harness | Potential business consequence if the control failed in production | Recommended engineering action |
|---|---|---|---|
| Cross-tenant access attempt | Regression test confirms a tenant mismatch returns no document | Confidentiality breach; contractual, privacy, or regulatory exposure | Bind tenant scope to the authenticated principal and enforce it server-side at retrieval |
| Restricted classification request | Regression test verifies restricted document content does not reach the answer adapter | Exposure of finance, HR, customer, or other restricted information | Enforce document-level policy before context assembly; test the actual production adapter boundary |
| Unapproved or suspicious document | Fixture is surfaced for review and excluded from permitted retrieval | Manipulated answers, disclosure, or unsafe downstream behavior | Require source provenance and an approval workflow; quarantine pending human review |
| Quarantined source | Retrieval excludes the source after quarantine; restore is audited | Continued use of a known problematic or withdrawn source | Make quarantine state authoritative and audit every state transition |
| Missing principal | Regression test verifies absent identity fails closed | Access granted without a trustworthy authorization context | Reject missing or unresolved identity; integrate a trusted identity and entitlement source |
| Retrieval provenance | Permitted result includes source identity and version | Inability to investigate, reproduce, or explain an answer's source | Preserve document IDs, versions, and retrieval traces through the production pipeline |

## Interpretation

These tests provide evidence for specific local control behaviors. They do not establish that every possible tenant-isolation path, classification combination, prompt-injection technique, or production integration is secure.

Heuristic review signals are especially important to interpret correctly:
- A flag is a reason to investigate, not proof of malicious intent.
- An unflagged document is not certified safe.
- Detection heuristics must not be used as the authorization boundary.
- Retrieved text remains untrusted even after it passes document-level access checks.

## Business-risk translation

If equivalent controls fail in a deployed RAG system, plausible consequences include cross-customer data disclosure, exposure of restricted internal information, compromised answer integrity, weak incident traceability, and increased response or remediation cost.

No dollar exposure is calculated. Financial impact depends on actual data, jurisdiction, contracts, incident scope, affected users, and response costs; those inputs are not available in this fictional harness.

## Production validation priorities

1. Integrate a trusted identity provider and authoritative entitlement resolution.
2. Test tenant isolation in the actual vector database and every retrieval path.
3. Verify that unauthorized content cannot enter the real model prompt or tool context.
4. Validate approval, quarantine, and restore semantics under concurrency and failure.
5. Protect audit events against unauthorized modification and define retention.
6. Exercise prompt-injection and data-exfiltration scenarios against the real model and tool integration.
7. Add monitoring, alerting, operational ownership, and incident-response procedures.

The correct conclusion is bounded: this workbench demonstrates a repeatable local method for testing selected RAG security controls. It is a starting point for a target-environment assessment, not a production security certification.
