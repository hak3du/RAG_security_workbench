# Production readiness: explicit exit criteria

## Current status

**Status: research and assessment workbench; not production deployed or production certified.**

The project has a reproducible local release pipeline and a synthetic HTTP reference target. It is an assessment client plus local reference implementation, not an inline authorization gateway, hosted SaaS product, or complete production RAG application.

## Readiness gates

| Gate | Current evidence | Exit criteria |
|---|---|---|
| Reproducible engineering | Local release pipeline passed: 32 tests, nine-case assessment, attack-to-fix demo, Bandit and pip-audit | Keep all gates green on supported Python and operating-system versions |
| Hosted CI | Workflow configured; latest recorded run failed without inspectable step records | Obtain a completed hosted run with every step visible and passing; retain artifacts |
| Real RAG integration | Bounded HTTP assessment adapter and synthetic lexical reference target | Integrate with a real staging RAG endpoint and document its API, identity, retrieval and model boundaries |
| Identity and entitlements | Static fixture provider; OAuth2 introspection adapter with mocked/unit tests | Validate issuer, audience, token lifecycle, authoritative roles and revocation against a real IdP |
| Retrieval isolation | Synthetic tenant, role and approval cases | Validate all retrieval paths, filters, caches, rerankers and index namespaces in the target vector store |
| Model-context boundary | Authorization design and local adapter tests | Prove forbidden content never enters the actual prompt/context or downstream tool path |
| Source lifecycle | Synthetic approval, quarantine, provenance and restore behavior | Test ingestion, re-indexing, version changes, concurrent updates and failure recovery |
| Audit and privacy | Metadata-minimized local evidence and optional keyed pseudonyms | Validate data classification, redaction, retention, access control, tamper resistance and incident export |
| Operations | Documentation and bounded request/response behavior | Add deployment hardening, secret management, monitoring, alerting, ownership, backup and incident procedures |
| Independent validation | No independent review claimed | Obtain a documented review by an external engineer or authorized customer security team |
| Customer outcome | No customer engagement claimed | Complete an authorized staging assessment, remediation retest and customer-approved case study |

## Mandatory safety and scope boundaries

- Never expose the intentionally vulnerable reference mode beyond loopback.
- Never run the assessment against a third-party endpoint without explicit written authorization and a customer-controlled scope.
- Treat HMAC scope signing as a technical integrity/authorization gate, not as a substitute for legal permission.
- Use synthetic test documents and customer-issued test identities.
- Review query strings, source paths, identifiers and report metadata before sharing; metadata can still be sensitive.
- Do not represent a clean configured test matrix as proof that untested controls are secure.

## Release decision

A release may be described as a **validated local assessment workbench** when its local pipeline is reproducible and the generated evidence is inspectable.

It may be described as **hosted-CI validated** only after the hosted workflow has completed successfully with visible step results.

It may be described as **customer-integrated** only after a documented authorized staging integration has been executed.

It may be described as **production-ready for a defined deployment** only after the relevant identity, vector database, model, storage, audit, operational, resilience, privacy and security controls have been tested in that deployment and independently reviewed.

These labels are deliberately specific. Readiness is a property of a defined deployment and operating model, not a score assigned to a repository.
