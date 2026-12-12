# Live RAG Assessment v0.1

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

## Current v0.1 boundaries

- Generic JSON HTTP contract; no vendor-specific connectors yet.
- Separate bearer-token environment variables per test identity. The target must bind each token to the authenticated principal and must not trust the identity claims echoed in the JSON body.
- Synthetic corpus manifest validation; no automated fixture upload.
- Deterministic expected/forbidden chunk checks; no embedding/model quality scoring.
- No runtime firewall, policy mutation, or automatic remediation.
- No proof of identity-provider correctness beyond the supplied test identity claims.
- Severity is attached to a test case's declared impact; findings require human review before customer reporting.

## Run

See the root README for scope signing and CLI instructions. Example configuration is `assessment-config.yaml`; the unsigned scope template is `assessment-scope.example.json` and must not be used as authorization.
