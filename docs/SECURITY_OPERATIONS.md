# Security Operations Playbook

## Purpose and operating boundary

This playbook translates the assessment harness into an operational security workflow for a team operating a RAG product. It is a reference process, not evidence that the repository is connected to a customer's production systems or staffed security function.

## Security ownership

| Function | Accountable owner | Required operating evidence |
|---|---|---|
| Product security | Product/security engineering lead | Threat model, security requirements, design-review decisions |
| Vulnerability management | Security operations owner | Finding register, severity, owner, due date, remediation and retest |
| Secure SDLC | Engineering leads | CI security results, reviewed exceptions, release-gate decisions |
| Incident response | Incident commander | Timeline, scope, containment decisions, evidence preservation, post-incident actions |
| Identity and access | Identity/platform owner | Authoritative principal mapping, entitlement source, revocation evidence |
| RAG data governance | Data/product owner | Source provenance, approval state, retention and quarantine ownership |

## Vulnerability management lifecycle

1. **Intake:** record source, affected component, reproducible steps, affected versions, evidence references, and reporter.
2. **Triage:** validate reproducibility and distinguish confirmed impact from suspected impact. Assign severity based on confidentiality, integrity, availability, tenant boundary, exploitability, and exposure.
3. **Ownership:** assign one accountable engineering owner and a target remediation date. Track accepted risk separately from unresolved work.
4. **Remediation:** prefer root-cause fixes; document compensating controls where a complete fix cannot ship immediately.
5. **Verification:** reproduce the original condition, run the regression test, and preserve before/after evidence.
6. **Closure:** close only when the fix is verified or a named risk owner formally accepts the residual risk.

Suggested initial response targets (adapt to contractual and regulatory obligations):
- Critical: immediate incident/security escalation; containment decision measured in hours.
- High: same-business-day triage and an expedited remediation plan.
- Medium: triage within five business days with a tracked remediation date.
- Low: prioritize in the normal engineering backlog with an explicit owner.

These are proposed operating targets, not a claim of an established SLA.

## RAG-specific incident response

### Trigger conditions
- Confirmed or suspected cross-tenant retrieval.
- Restricted chunk returned to an unauthorized principal.
- A revoked principal retains access.
- Source identifier or source path does not match the approved provenance manifest.
- Unapproved or quarantined source enters model context.
- Unexpected tool invocation or data egress attributable to retrieved content.

### Response sequence
1. **Declare and assign:** appoint an incident commander and security/engineering responders.
2. **Preserve:** retain request IDs, identity-provider decision logs, retrieval traces, chunk IDs, source versions, deployment identifiers, and timestamps. Avoid copying raw customer content into general-purpose incident tickets.
3. **Scope:** identify affected tenants, principals, documents, retrieval paths, model/tool boundaries, and time window.
4. **Contain:** revoke compromised credentials, disable the affected retrieval path, quarantine implicated sources, or enforce a temporary deny rule. Prefer reversible controls with a documented owner.
5. **Eradicate:** fix the policy, identity, index, provenance, or ingestion root cause.
6. **Recover:** restore service only after targeted retesting and owner approval.
7. **Learn:** complete a post-incident review with root cause, contributing conditions, detection gaps, customer impact assessment, and tracked corrective actions.

## Secure SDLC control catalogue

| Stage | Control | Evidence |
|---|---|---|
| Design | Threat modelling for tenant boundaries, retrieval trust, model/tool authority and data egress | Reviewed threat model and design decisions |
| Commit | Static analysis and secret scanning | CI run, findings and reviewed exceptions |
| Build | Dependency and software composition analysis | Dependency inventory and vulnerability report |
| Test | Authorization, tenant isolation, provenance and negative-path regression tests | Test output and fixtures |
| Pre-release | DAST against an explicitly authorized staging target; no production probing by default | Signed scope, request log, findings |
| Deploy | Least-privilege workload identity, protected secrets, reviewed configuration | Deployment configuration and access review |
| Operate | Alerting, audit retention, vulnerability triage and incident exercises | Metrics, incident records and review actions |

The repository's CI workflow runs unit/regression tests, Bandit static analysis and dependency auditing. These are useful automated gates, not substitutes for peer review, DAST, threat modelling or production telemetry.

## Metrics for leadership and engineering

Track trends rather than vanity totals:
- Open findings by severity and age.
- Mean time to acknowledge, remediate and verify by severity.
- Percentage of critical/high findings with an owner and target date.
- Recurrence rate after remediation.
- CI security-gate pass rate and exception age.
- Coverage of critical authorization paths by negative tests.
- Number of provenance mismatches and unapproved-source retrievals.
- Incident time to contain and time to restore.
- Percentage of production retrieval paths covered by an authorized assessment.

Metrics must state their denominator, time window and data source. A rising finding count can reflect better detection rather than worsening security.

## Build-versus-buy decision record

For each proposed security tool, document:
- Required control and measurable outcome.
- Existing platform capability and integration cost.
- Coverage, false-positive burden, maintenance ownership and data handling.
- Deployment model, access requirements and vendor risk.
- Total operating cost and exit/migration path.
- Decision owner, accepted limitations and review date.

Prefer a maintained platform capability when it meets the requirement with lower operational burden. Build custom automation only where a demonstrable gap exists and the team can own its lifecycle.

## Evidence handling

The assessment JSONL is metadata-only with respect to returned chunk content. Query strings, source paths, identity labels, scores and version identifiers can still be sensitive. Restrict access, redact before external sharing, define retention, and preserve hashes or immutable storage where required by the engagement.
