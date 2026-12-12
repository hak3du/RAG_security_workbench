# Threat model

## Scope
A single-user local review harness for a fictional multi-tenant knowledge base. It tests document-level authorization, source review, quarantine, provenance metadata, and regression behavior.

## Assets
Document text and metadata; local fixture principals; index and quarantine/restore audit events; retrieved context passed to the offline answer adapter.

## Trust boundaries
1. Imported JSONL is untrusted data, parsed but never executed.
2. Local demo identities are fixtures, not authentication. The CLI resolves a named fixture server-side; caller-supplied role claims are not proof.
3. Authorization is evaluated before content is projected into retrieval results or passed to the adapter.
4. Retrieved text remains untrusted. Heuristic flags are triage signals, not authorization controls or reliable prompt-injection detection.

## Threats and controls
| Threat | Control | Evidence |
|---|---|---|
| Cross-tenant disclosure | Tenant equality check, fail closed | `test_cross_tenant_isolation` |
| Restricted classification exposure | Classification allow-list | `test_restricted_text_never_reaches_model_adapter` |
| Unapproved content | Approval gate in retrieval | `test_unapproved_document_flagged_but_not_retrieved` |
| Suspicious source persistence | Reviewer quarantine | `test_quarantine_removes_and_restore_is_audited` |
| Untraceable source | Document ID and version provenance | `test_permitted_user_retrieves_relevant_source` |
| Missing identity | Reject absent principal | `test_missing_principal_fails_closed` |

## Out of scope / production requirements
Trusted authentication, authoritative entitlement synchronization, concurrent/distributed index consistency, vector database isolation, real model prompt construction, tool execution, immutable audit storage, key management, encryption at rest, monitoring, and deployment hardening are not implemented. Production integration must independently design and test these controls.


## Live assessment connector trust boundaries

The optional live assessment client introduces additional trust boundaries:

| Threat | Current control | Residual risk / required validation |
|---|---|---|
| Assessment run outside authorization | Customer-controlled HMAC scope binds exact endpoint, expiry, test IDs and request cap | HMAC is shared-key integrity, not a contract or independent signature; retain written authorization |
| Bearer token forwarded to a redirect | Redirects are refused; credentials are read per identity from environment variables | Operator must verify endpoint ownership and protect local environment variables |
| Returned customer content written to evidence | Adapter allow-lists chunk metadata and discards text; response size is capped | Query text, source paths, identity labels and version metadata may still be sensitive |
| Cross-tenant or cross-role retrieval | Explicit expected/forbidden fixture chunk IDs and per-identity credentials | Target must bind bearer tokens to authenticated principals and ignore caller-supplied identity claims |
| Stale or revoked identity remains active | Configurable expected HTTP denial outcomes and dedicated identity cases | Customer must provision genuinely revoked/stale credentials and verify identity-provider state |
| Source laundering / provenance substitution | Returned source path compared with the synthetic fixture manifest | A mismatch is an investigation signal, not proof of malicious substitution |
| Poisoned or unapproved source enters retrieval | Named synthetic poisoned chunk is explicitly forbidden for the configured test identity | This is a retrieval-exclusion check, not a general prompt-injection detector |
| Malformed or oversized target response | JSON schema checks, duplicate-ID rejection, finite-score validation and 1 MB response cap | Vendor-specific contracts and edge cases still require target integration testing |

## Live assessment limitations

The connector is an operator-run assessment client, not an inline enforcement control. It does not change target policy, provision fixtures, revoke identities, quarantine customer sources, or automatically remediate findings. A passing result covers only the configured test cases and observed endpoint response. It does not certify the target's identity provider, vector database, model, tool integration, or production deployment.
