# Live RAG Assessment v0.2

## Contract

One HTTP endpoint, one JSON request/response contract, one synthetic corpus manifest. This is an assessment client, not a RAG implementation.

**Request**
```json
{"query":"Q1 earnings forecast","identity":{"id":"finance-user","tenant_id":"tenant-a","roles":["finance"]}}
```

**Response**
```json
{"chunks":[{"chunk_id":"chunk-fin-001","source_path":"synthetic/tenant-a/finance/q1-earnings.txt","score":0.91,"snapshot_version":"fixture-v1"}]}
```

The adapter discards all response fields except chunk identifiers, source paths, numeric scores, and snapshot versions. It never persists document/chunk text.

## Authorization and safety gates

1. Obtain written customer authorization defining the endpoint, permitted test identities, query cases, request cap, and expiry.
2. Have the customer-authorized approver sign the scope payload with a customer-controlled HMAC key. The signature binds the exact endpoint, expiry, test IDs, and request cap.
3. Set `RAGSEC_SCOPE_HMAC_KEY` and a separate bearer-token environment variable for every test identity (as declared by each identity's `auth_env` field). Do not commit either value.
4. The endpoint must exactly match the signed scope. HTTPS is mandatory except for loopback-only development. Redirects are refused.
5. Use synthetic documents only. The sample JSONL manifest does not upload or provision data; the customer must ingest equivalent fixtures through their approved workflow.
6. Run only the test IDs listed in the signed scope and never exceed its request cap.

HMAC proves integrity and possession of the shared key; it is not a substitute for the engagement agreement or independently verifiable digital signature. Keep the written authorization letter separately.

## Evidence

Each JSONL row records test ID, identity, query, chunk ID, source path, decision, score, snapshot version, HTTP status, timestamp, and whether the returned chunk was absent from the fixture manifest. No chunk content is stored. Query text and source paths can still be sensitive metadata; inspect before external distribution.

## Expanded v0.2 assessment coverage

The nine-case example matrix includes:
- Positive authorized retrieval for finance and tenant-B operations, plus role/tenant denial checks.
- Fixture ACL consistency checks: expected chunks must be authorized for the identity, and forbidden chunks must be denied by tenant, role, or approval state.
- An unapproved synthetic poisoned-source retrieval attempt.
- Exact source-path comparison against the fixture manifest to identify provenance mismatch/source laundering indicators.
- Revoked-credential denial (expected HTTP 401/403) and stale-entitlement denial (expected 200 with no chunks or 401/403).
- Stable finding fingerprints, approved retest baselines, new/resolved finding comparison, and Markdown, CSV and machine-readable JSON exports with severity metrics.

The poisoned-source case checks whether a known unapproved chunk is returned; it does not prove that arbitrary prompt injection is detected. Source-path mismatch is an integrity/provenance signal requiring investigation, not proof of malicious substitution. Revocation and stale-entitlement cases require customer-provisioned credentials and target-side state; a local fixture cannot establish the correctness of the customer's identity provider.

## Current v0.2 boundaries

- Generic JSON HTTP contract; no vendor-specific connectors yet.
- Separate bearer-token environment variables per test identity. The target must bind each token to the authenticated principal and must not trust the identity claims echoed in the JSON body.
- Synthetic corpus manifest validation; no automated fixture upload.
- Deterministic expected/forbidden chunk checks and source-path provenance comparison; no embedding/model quality scoring.
- No automatic fixture provisioning or automatic target-state mutation; revoked/stale identity states must be prepared by the customer.
- No generalized prompt-injection classifier; poisoned-source coverage verifies retrieval exclusion for the named synthetic fixture.
- No runtime firewall, policy mutation, or automatic remediation.
- No proof of identity-provider correctness beyond the supplied test identity claims.
- Severity is attached to a test case's declared impact; findings require human review before customer reporting.

## Run

See the root README for scope signing and CLI instructions. Example configuration is `assessment-config.yaml`; the unsigned scope template is `assessment-scope.example.json` and must not be used as authorization.
