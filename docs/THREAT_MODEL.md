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
