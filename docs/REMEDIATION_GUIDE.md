# RAG Security Remediation and Retest Guide

## Operating sequence

1. Preserve the original assessment JSON, JSONL evidence, scope file, and approved baseline. Record the assessment commit and target build/version.
2. Triage each finding with the target owner. Confirm whether the observation is reproducible and whether fixture metadata accurately represents the target's authoritative ACL and source provenance.
3. Assign one remediation owner, one due date, and one change/ticket reference per finding. Do not close a finding based only on a code change or a verbal assurance.
4. Deploy the fix to the authorized staging target. Record the deployed build, identity-provider configuration version, index/collection version, and policy version.
5. Re-run the same signed-scope test IDs against the same endpoint and fixture state. Use the original approved baseline with `--baseline`; do not overwrite it during retest.
6. Review new, persistent, and resolved findings. A finding is resolved only when its original failing condition no longer reproduces and the positive control still succeeds.
7. Generate a new approved baseline only after a human reviewer accepts the residual risk and documents the approval.

## Finding-specific remediation

| Finding | Remediation focus | Required retest evidence |
|---|---|---|
| `forbidden_chunk_returned` | Enforce tenant, role and document ACL checks before context construction; derive principal from verified authentication, never request-body claims. | Forbidden chunk absent for denied identity; authorized positive control still returns it. |
| `unknown_fixture_chunk_returned` | Reconcile index namespace, ingestion manifest and source ownership; reject unregistered chunks from the approved corpus. | No unknown chunk IDs; manifest/index snapshot identifiers recorded. |
| `unclassified_fixture_chunk_returned` | Add the source to an approved test manifest or remove it from retrieval until classified. | All returned chunks map to an explicitly classified fixture record. |
| `source_path_mismatch` | Bind chunk IDs to immutable source/version metadata; validate provenance at ingestion and retrieval. | Canonical source path and version match the approved manifest. |
| `unexpected_http_status` | Inspect authentication, authorization, gateway and service error handling; do not convert errors into permissive empty results. | Expected status and structured decision are observed for each identity state. |
| `expected_chunk_missing` | Verify the positive-control fixture, index freshness and intended entitlement; distinguish availability defects from security denials. | Authorized positive control retrieves the expected chunk after the change. |

## Identity-provider remediation

- Use OAuth2/OIDC token validation or RFC 7662 introspection at the resource boundary; verify issuer, audience, expiry, signature/introspection result and active status.
- Resolve tenant and roles from authoritative identity/entitlement claims. Do not trust identity, tenant or role fields supplied in the RAG request body.
- Test revoked sessions and changed entitlements against the real provider and target. A local mock proves adapter behavior only.
- Keep client secrets and bearer tokens in the deployment secret manager; rotate them and never place them in config, evidence, CI logs or Git.

## Telemetry and evidence requirements

Capture request ID, UTC timestamp, pseudonymous subject/tenant references, model and model version, prompt-template hash, policy version, retrieval latency, HTTP status, decision, retrieved chunk IDs and normalized content hashes. Do not store bearer tokens, raw document text, raw prompts or raw queries in the telemetry stream. Configure `RAGSEC_TELEMETRY_HMAC_KEY` (32+ random characters) to create stable keyed pseudonyms; without it, identity references are null and the telemetry explicitly marks pseudonymization as disabled.

Keep telemetry access-controlled and retention-limited. Query hashes and chunk hashes are correlation evidence, not proof that source content is safe or unchanged across every pipeline stage.

## Closure criteria

A finding can be marked resolved only when:
- the same signed-scope test reproduces the original boundary condition;
- the failing behavior is absent after the remediation;
- the relevant positive control still succeeds;
- no new HIGH/CRITICAL regression is introduced;
- the evidence and report reference the deployed target build and policy/index versions; and
- a reviewer approves the residual risk and updates the baseline deliberately.

A clean retest means only that the configured cases passed against the identified target snapshot. It is not a certification or proof of complete RAG security.
