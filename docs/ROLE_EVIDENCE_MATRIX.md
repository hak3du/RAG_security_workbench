# Security Engineering Evidence Matrix

This matrix maps the repository's verifiable artifacts to the responsibilities in a senior product/security engineering role. It distinguishes implemented controls, documented operating models, and work that still requires a real target or production environment.

## Responsibility-to-evidence mapping

| Role responsibility | Repository evidence | Evidence level | Remaining validation |
|---|---|---|---|
| Vulnerability management | Severity classification, stable finding fingerprints, baseline comparison, resolved/new finding tracking | Implemented assessment workflow | Validate severity and remediation lifecycle with a customer-owned target and real engineering owners |
| Identity and access management | Pluggable static provider and OAuth2 RFC 7662 introspection adapter; reference target resolves tokens server-side | Implemented adapter; mock/unit-tested | Connect and validate a real IdP, issuer, audience, client credentials and authoritative entitlements |\n| SAST and secure SDLC | Regression tests, loopback HTTP assessment matrix, HIGH/CRITICAL severity gate, Bandit and dependency audit | CI workflow configured | Verify successful hosted workflow runs and tune findings/exceptions |
| DAST / application security review | Signed-scope HTTP assessment, role/tenant negative tests, source provenance checks | Implemented client; no customer target tested | Run against an authorized staging endpoint and preserve actual results |
| Product security / threat modelling | Threat model, trust boundaries, fixture ACL validation, authorization-before-context design | Documented and locally tested | Validate actual identity provider, vector index, model gateway and tool boundaries |
| Security operations | Vulnerability management and incident-response playbook | Operating model documented | Assign accountable owners, on-call rota, alerting and service-level targets in a real team |
| Detection engineering | RAG detection catalogue plus structured JSONL request telemetry (request IDs, model/policy versions, latency, chunk IDs/content hashes, keyed identity pseudonyms) | Implemented metadata telemetry on the assessment path | Connect target-side events across API, IdP, vector store and model gateway; validate retention, alert delivery and false-positive rates |
| Incident response | RAG-specific preserve/scope/contain/eradicate/recover/learn workflow | Playbook documented | Exercise a tabletop or live incident simulation with the operating team |
| Security metrics | Passed/failed tests, findings by severity, baseline regressions and machine-readable JSON report | Implemented report metrics | Connect to a durable reporting system and define denominators/time windows |
| Build-versus-buy decisions | Tool-selection decision record in security operations playbook | Decision framework documented | Complete a real tool evaluation with cost, integration and operational data |
| Bug bounty / disclosure support | Responsible vulnerability disclosure policy and researcher safety boundary | Intake policy documented | No bounty platform, triage portal, rewards budget or live program is implemented |
| Cloud / network security | Not established by this repository | Not evidenced here | Demonstrate separately against a real cloud/network environment and its controls |

## What is genuinely demonstrated

- A scoped HTTP assessment client with per-identity bearer credentials, bounded requests, redirect refusal, response-size limits, metadata minimization and exact signed-scope binding.
- A loopback reference RAG HTTP target that enforces tenant, role and approval filters before returning synthetic chunk metadata.
- A pluggable identity-provider interface with a static test provider and an OAuth2 RFC 7662 introspection adapter.
- Structured request telemetry with model/policy identifiers, latency, query and content hashes, retrieved chunk IDs and optional keyed pseudonyms.
- A CI integration assessment configured to run the nine-case matrix against the reference target and block HIGH/CRITICAL findings.
- Explicit positive and negative authorization cases across two tenants and multiple roles.
- Expected authentication-denial outcomes for revoked and stale identity states.
- A synthetic unapproved poisoned-source retrieval case.
- Source-path provenance comparison and explicit unknown/unclassified chunk handling.
- Metadata-only JSONL evidence, JSON/Markdown/CSV reports, severity metrics and retest baselines.
- A local HTTP contract integration test and a deterministic nine-case matrix test.
- CI configuration for regression tests, Bandit and dependency auditing.

## What this repository cannot prove

- Five or more years of professional security employment.
- Ownership of a production security operations function or customer incident.
- Successful testing of Cohere infrastructure or any other third-party system.
- Production-grade identity, vector database, model, tool execution, monitoring, immutable audit or cloud deployment controls.
- An operating bug bounty program or external vulnerability intake service.
- A clean CI result until the hosted workflow executes successfully and its job logs are available.

## Interview demonstration sequence

1. Explain the threat model and why authorization must happen before model-context construction.
2. Walk through the nine-case assessment matrix and show how fixture ACL metadata prevents invalid positive/negative test definitions.
3. Demonstrate the HTTP connector's credential handling, redirect refusal, response-size cap and metadata-only output.
4. Trigger a forbidden chunk and a provenance mismatch; explain why these are distinct findings.
5. Generate a baseline, introduce a regression, and show how the retest gate detects new high/critical findings.
6. Translate the finding into business risk, incident containment, remediation ownership and retest evidence.

The strongest presentation is precise: show the executable artifact, identify exactly what was tested, and state what still needs a customer environment. That is more credible than presenting a local harness as a production security platform.
