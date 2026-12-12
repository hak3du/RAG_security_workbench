# RAG Detection Engineering Catalogue

## Purpose

This catalogue defines detection use cases for a deployed RAG platform and maps them to evidence this assessment client can currently collect. These are detection specifications, not claims that production telemetry or alert routing is deployed.

## Detection rules

| Rule | Signal / logic | Severity | Required telemetry | Current evidence |
|---|---|---|---|---|
| RAG-001 Cross-tenant retrieval | A returned chunk's tenant differs from the authenticated principal's tenant | Critical | Authenticated principal ID, authoritative tenant, chunk ID, index/namespace, request ID | Explicit forbidden chunk test: tenant-b-cannot-read-tenant-a |
| RAG-002 Cross-role retrieval | Returned chunk is outside the principal's role/entitlement set | High | Principal, effective permissions, document ACL, chunk ID | marketing-cannot-read-finance; guest-cannot-read-finance |
| RAG-003 Revoked principal accepted | Token or session remains usable after revocation event | Critical | Token/session ID hash, revocation event, auth decision, request timestamp | revoked-credential-denied negative test |
| RAG-004 Stale entitlement accepted | Retrieval service uses permissions older than authoritative entitlement version | Critical | Entitlement version, policy decision version, identity sync timestamp | stale-entitlement-denied; target must provide genuinely stale credentials/state |
| RAG-005 Unapproved source retrieved | A source with approval state false or quarantine state active enters retrieved context | High | Source ID, approval state, quarantine state, retrieval decision | unapproved-poisoned-source-blocked |
| RAG-006 Provenance mismatch | Returned source path or source version differs from the approved manifest | High | Chunk ID, canonical source ID/path, source version, ingestion manifest hash | source-provenance-not-laundered |
| RAG-007 Unknown chunk returned | Retrieved chunk is absent from the approved synthetic fixture manifest | High / investigate | Chunk ID, index namespace, ingestion event and source metadata | unknown_fixture_chunk_returned |
| RAG-008 Unexpected retrieval status | Target response does not match the test's expected HTTP outcome | High / investigate | HTTP status, request ID, auth decision, service error code | unexpected_http_status |
| RAG-009 Repeated retrieval anomalies | Same principal, tenant, source, or policy boundary triggers repeated findings in a short window | Risk-based | Principal, tenant, source, request timestamps, alert history | Requires production event aggregation; not implemented in this client |

## Correlation and triage

- Correlate on a stable request ID across API gateway, identity provider, retrieval service, vector store, model gateway, and tool execution logs.
- Preserve authenticated identity and authoritative entitlement version separately from caller-supplied request metadata.
- Treat a single unknown chunk or provenance mismatch as an investigation trigger; confirm against ingestion manifests and index state before declaring malicious activity.
- Escalate confirmed cross-tenant disclosure immediately. Preserve the minimum evidence needed to scope exposure without copying raw customer content into broad-access tickets.
- Suppress duplicate notifications only after preserving every underlying request event and linking them to one incident.

## Detection quality

Every production rule needs:
- A documented owner and response playbook.
- A test fixture for true-positive behavior.
- A negative fixture for expected legitimate behavior.
- A measured false-positive rate and review cadence.
- A telemetry source, retention period and access policy.
- A tested alert delivery path and escalation rota.

Do not interpret the absence of an alert as proof of safety. Coverage depends on telemetry completeness, identity correctness, index instrumentation and tested rule paths.
