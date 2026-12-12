# Findings and risk translation

This repository contains fictional test data and deterministic tests. These observations are not claims about a customer environment.

| Finding | Observed evidence | Potential business consequence | Recommended action |
|---|---|---|---|
| Cross-tenant access attempt | Regression test confirms tenant mismatch returns no document | Confidentiality breach, contractual or regulatory exposure | Bind tenant scope to authenticated identity and enforce server-side |
| Restricted classification request | Adapter receives no restricted document ID in the test | Exposure of finance, HR, or customer information | Enforce document-level policy before context assembly |
| Unapproved/suspicious document | Fixture appears in review queue and is excluded from retrieval | Manipulated answers or unsafe downstream behavior | Require provenance and approval workflow; quarantine pending review |
| Quarantined source | Subsequent retrieval excludes source; restore is audited | Continued retrieval of a known problematic source | Keep quarantine state authoritative and audit every transition |

No dollar exposure is calculated. Financial impact depends on actual data, jurisdiction, contracts, incident scope, and response costs; those inputs are absent. Heuristic flags are not proof of malicious intent, and an unflagged document is not certified safe.
