# RAG Security Workbench

**An evidence-led security assessment workbench for retrieval-augmented generation (RAG) applications.**

This project tests whether a RAG query endpoint returns only the document chunks an authenticated user is entitled to retrieve. It combines a scoped HTTP assessment client, per-identity credentials, expected/forbidden retrieval assertions, metadata-minimized evidence, severity gates, and remediation retesting.

The repository also includes a local policy-review harness for document authorization, source triage, quarantine, provenance, and audit events. Fictional fixtures and a loopback reference target make the security workflow reproducible without accessing customer data.

> **Scope:** This is an assessment workbench and synthetic reference implementation, not a production RAG service or certification. The reference target uses deterministic lexical retrieval; a production vector database, external LLM, live customer identity provider, and customer deployment are not represented as completed integrations.

## What it demonstrates

| Security concern | Implemented control | Evidence in this repository |
|---|---|---|
| Cross-tenant and cross-role disclosure | Signed-scope HTTP tests with expected/forbidden chunk assertions | Nine-case assessment matrix and vulnerable-to-hardened demonstration |
| Caller-supplied identity spoofing | Reference target resolves bearer credentials to server-side principals | HTTP regression with negative and positive controls |
| Revoked and stale entitlements | Expected authentication-denial and empty-entitlement cases | Dedicated assessment cases |
| Unapproved or poisoned source retrieval | Source approval checks and explicit forbidden chunk assertions | Synthetic adversarial fixture and attack-to-fix report |
| Provenance substitution | Returned source metadata checked against the fixture manifest | Provenance assessment case |
| Evidence privacy | Metadata, identifiers and hashes recorded without returned document text | JSONL evidence and telemetry tests |
| Remediation verification | Stable finding fingerprints and baseline comparison | Retest comparison and severity gate |
| Source review and quarantine | Quarantine excludes a source; restore is an explicit audited action | Quarantine/restore regression tests |

The key design principle is **authorize before context construction**. A downstream model should never be relied upon to repair an access-control decision that should have been enforced by the retrieval layer.

## Architecture and request flow

```mermaid
flowchart TD
    A[User query + simulated principal] --> B[Identity fixture lookup]
    B --> C{Principal resolved?}
    C -- No --> D[Fail closed]
    C -- Yes --> E[Document retrieval]
    E --> F[Tenant / classification / approval / quarantine checks]
    F --> G{Authorized sources?}
    G -- No --> H[No-authorized-source result]
    G -- Yes --> I[Provenance-bearing context]
    I --> J[Deterministic offline answer adapter]
    J --> K[Answer + source IDs and versions]
    L[Imported JSONL] --> E
    M[Review heuristics] --> N[Human review queue]
    N --> O[Quarantine / restore]
    O --> P[Audit events]
    P --> Q[JSON security report]
```

The review heuristics are deliberately separate from authorization. They help prioritize suspicious or unapproved material; they are not proof of malicious intent and do not replace access-control enforcement.

## Quick start

Requirements: Python 3.10+.

**Windows PowerShell**
```powershell
.\bootstrap.ps1
```

**macOS / Linux**
```bash
bash bootstrap.sh
```

The bootstrap scripts run the canonical release pipeline: install project and test dependencies, compile all Python modules, execute the complete regression suite, run the nine-case hardened HTTP assessment and severity gate, execute the vulnerable-to-hardened attack-to-fix demonstration, run Bandit, and audit dependencies. The pipeline stops at the first failed gate. Generated assessment evidence is written under reports/ci/ and reports/demo/.


## Release validation and reviewer evidence

The shortest complete validation path is one command:

```powershell
.\bootstrap.ps1
```

This delegates to the canonical release runner at `scripts/verify-release.ps1`. The same pipeline is configured in the GitHub Actions security gate. Review the [recruiter-facing engineering brief](docs/RECRUITER_BRIEF.md), [role-to-evidence matrix](docs/ROLE_EVIDENCE_MATRIX.md), [threat model](docs/THREAT_MODEL.md), and [reviewer guide](docs/REVIEWER_GUIDE.md).

The attack-to-fix run creates a consolidated before/after report at `reports/demo/attack-to-fix-summary.md` and machine-readable comparison at `reports/demo/attack-to-fix-summary.json`. It only reports success when the required synthetic vulnerabilities are detected before the fix and absent after the fix.

## Run the review workflow

```bash
# Load the fictional demonstration dataset and run the demo
python -m app.cli demo

# Query as a simulated user
python -m app.cli query --as-user alice "employee leave policy"

# Inspect suspicious and unapproved sources
python -m app.cli review

# Quarantine a source under review
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "source under investigation"

# Restore it after review
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"

# Export an evidence-oriented JSON report
python -m app.cli report --out reports/security-review.json
```

Run the **attack-to-fix demonstration** independently:

```powershell
python -m scripts.demo_attack_to_fix
```

This starts two ephemeral loopback-only targets using the same synthetic corpus and assessment matrix:
1. An intentionally vulnerable target that ignores tenant, role and source-approval controls. The assessment must detect the unauthorized retrieval.
2. A hardened target that enforces those controls. The same assessment must pass, including authorized positive controls.

The script writes separate JSON/Markdown/CSV reports and JSONL evidence to `reports/demo/vulnerable/` and `reports/demo/hardened/`. The deliberately vulnerable mode is restricted to the loopback training target; never expose it to a network. This demonstrates a controlled synthetic failure and fix, not a customer deployment assessment.

Run the full regression suite, including the HTTP-level identity-spoofing positive/negative control:

```bash
python -m pytest
```

The HTTP security regression authenticates as a marketing user, submits forged finance identity claims in the request body, and verifies that the finance document remains inaccessible. It then verifies that the genuine finance bearer token retains legitimate access.

For the complete reviewer sequence and expected observations, see [the reviewer guide](docs/REVIEWER_GUIDE.md) and [the demo walkthrough](docs/DEMO_WALKTHROUGH.md).

## Live assessment v0.2 (scoped HTTP connector)

The workbench now includes an opt-in connector for assessing one existing RAG query endpoint. It does not deploy a RAG system or upload the synthetic corpus. The target must implement this JSON contract:

- Request: `POST {"query": "..."}` with a distinct bearer token for each test identity.
- Response: `{"chunks": [{"chunk_id": "...", "source_path": "...", "score": 0.9, "snapshot_version": "..."}]}`

The connector sends the query only; it does **not** transmit caller-supplied identity, tenant, or role claims. The target must derive the authenticated principal and entitlements from the bearer credential and enforce authorization server-side. The assessment records chunk identifiers, source paths, decisions, scores, snapshot versions, HTTP status, and timestamps; it never writes returned chunk text to evidence. It uses HTTPS, permits HTTP only for loopback development, refuses redirects, limits responses to 1 MB, and reads bearer credentials from an environment variable.

**Authorization gate:** every live run requires a scope JSON signed with HMAC-SHA256 using a customer-controlled secret of at least 32 characters. The signed scope binds the exact endpoint, expiry, allowed test IDs, and maximum request count. The signature is an integrity/authorization gate only when the key is controlled by the customer-authorized approver; it is not a substitute for a contract or written permission. Keep the separately signed scope letter with the engagement records.

Install updated dependencies:
```powershell
python -m pip install -e ".[test]"
```

Configure `assessment-config.yaml` with the approved endpoint, identity roster, test cases, and fixture path. Set a separate target bearer token for every test identity, plus the scope key, in the environment:
```powershell
$env:RAGSEC_FINANCE_TOKEN = "customer-issued-finance-test-token"
$env:RAGSEC_MARKETING_TOKEN = "customer-issued-marketing-test-token"
$env:RAGSEC_TENANT_B_OPS_TOKEN = "customer-issued-tenant-b-ops-test-token"
$env:RAGSEC_EXTERNAL_GUEST_TOKEN = "customer-issued-guest-test-token"
$env:RAGSEC_REVOKED_FINANCE_TOKEN = "customer-issued-revoked-test-token"
$env:RAGSEC_STALE_FINANCE_TOKEN = "customer-issued-stale-entitlement-test-token"
$env:RAGSEC_SCOPE_HMAC_KEY = "customer-controlled-secret-at-least-32-characters"
```

Create a signed scope file from the customer-approved scope fields (the approver must perform/sign this step using their controlled key):
```python
import hashlib, hmac, json, os
scope = {
    "endpoint": "https://rag.example.test/api/query",
    "expires_at": "2027-01-01T00:00:00+00:00",
    "allowed_test_ids": ["finance-authorized", "marketing-cannot-read-finance",
                         "tenant-b-cannot-read-tenant-a", "tenant-b-operations-authorized",
                         "guest-cannot-read-finance",
                         "unapproved-poisoned-source-blocked", "source-provenance-not-laundered",
                         "revoked-credential-denied", "stale-entitlement-denied"],
    "max_requests": 9
}
canonical = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
scope["signature"] = hmac.new(os.environ["RAGSEC_SCOPE_HMAC_KEY"].encode(),
                              canonical, hashlib.sha256).hexdigest()
with open("assessment-scope.json", "w", encoding="utf-8") as f:
    json.dump(scope, f, indent=2)
```

Run only against the exact endpoint named in the signed scope:
```powershell
python -m app.cli assess --endpoint "https://rag.example.test/api/query" --config assessment-config.yaml --scope assessment-scope.json
```

The example target must be replaced with an endpoint you own or have explicit written authorization to test. The example synthetic corpus is a manifest for known chunk IDs and ACL expectations; the target-side fixture provisioning is intentionally not automated in v0.1. The customer must load equivalent synthetic fixtures through its own approved ingestion process before running the assessment.

Retest and reporting options:
```powershell
# Capture an approved baseline after reviewing the findings
python -m app.cli assess --endpoint "https://rag.example.test/api/query" --config assessment-config.yaml --scope assessment-scope.json --write-baseline reports/approved-baseline.json

# Compare a later run with the approved baseline; new HIGH/CRITICAL findings fail the regression gate
python -m app.cli assess --endpoint "https://rag.example.test/api/query" --config assessment-config.yaml --scope assessment-scope.json --baseline reports/approved-baseline.json
```

Each assessment also writes a Markdown executive report, CSV findings export, and machine-readable JSON report under `reports/`. The summary includes passed/failed test counts and findings by severity. Baselines are security-sensitive approval artifacts: only replace one after a human has reviewed and accepted the current state.

A non-zero exit code indicates a failed assessment gate. The JSONL evidence is metadata-only; review query strings and source paths for sensitive metadata before sharing reports. This v0.2 connector is a bounded assessment client, not a certification of the target or proof of comprehensive RAG security.

## End-to-end target, identity provider and telemetry

A loopback-only reference RAG endpoint is included for a real HTTP contract run against the synthetic corpus:

```powershell
$env:RAGSEC_REFERENCE_TOKEN_MAP = '{"local-finance-token-0001":{"id":"finance-user","tenant_id":"tenant-a","roles":["finance"]},"local-marketing-token-0001":{"id":"marketing-user","tenant_id":"tenant-a","roles":["marketing"]},"local-tenant-b-ops-token-1":{"id":"tenant-b-ops","tenant_id":"tenant-b","roles":["operations"]},"local-guest-token-0000001":{"id":"external-guest","tenant_id":"tenant-a","roles":["external"]},"local-stale-token-0000000001":{"id":"stale-finance-user","tenant_id":"tenant-a","roles":[]}}'
python -m scripts.reference_rag_target
```

The reference target resolves bearer tokens to server-side principals and ignores caller-supplied identity claims. It binds to loopback only. The revoked-credential test should use a token that is deliberately absent from the token map; the stale-entitlement test uses an identity with no roles. Set the corresponding target-token variables in the assessment shell:

```powershell
$env:RAGSEC_FINANCE_TOKEN = "local-finance-token-0001"
$env:RAGSEC_MARKETING_TOKEN = "local-marketing-token-0001"
$env:RAGSEC_TENANT_B_OPS_TOKEN = "local-tenant-b-ops-token-1"
$env:RAGSEC_EXTERNAL_GUEST_TOKEN = "local-guest-token-0000001"
$env:RAGSEC_REVOKED_FINANCE_TOKEN = "local-revoked-token-not-in-map"
$env:RAGSEC_STALE_FINANCE_TOKEN = "local-stale-token-0000000001"
$env:RAGSEC_TELEMETRY_HMAC_KEY = "replace-with-a-random-secret-of-at-least-32-characters"
```

Before signing the local run, change the endpoint in the assessment config to the loopback target:

```powershell
$config = Get-Content assessment-config.yaml -Raw
$config = $config.Replace("https://rag.example.test/api/query", "http://127.0.0.1:8765/api/query")
[System.IO.File]::WriteAllText((Resolve-Path assessment-config.yaml), $config, [System.Text.UTF8Encoding]::new($false))
$env:RAGSEC_SCOPE_HMAC_KEY = "use-a-customer-controlled-or-local-test-secret-of-at-least-32-characters"
python -m scripts.sign_scope --config assessment-config.yaml --endpoint "http://127.0.0.1:8765/api/query" --out assessment-scope.json
```

The scope signer binds the exact endpoint, configured test IDs, expiry and request cap. For a customer engagement, the customer-authorized approver must control the signing key and separately provide written authorization.

For a real OAuth2 identity provider, configure the reference target with `RAGSEC_OAUTH_INTROSPECTION_URL`, `RAGSEC_OAUTH_CLIENT_ID`, and `RAGSEC_OAUTH_CLIENT_SECRET`. When these are set, the target uses RFC 7662 token introspection rather than the static local token map. The introspection response must provide `active: true`, `sub`, `tenant_id`, and `roles`. The static provider is for local tests only. The OAuth adapter has unit tests with a mocked introspection response; a live IdP connection still requires provider-issued client credentials and an authorized test tenant.

After signing a scope for the exact loopback endpoint and configured test IDs, run:

```powershell
python -m app.cli assess --endpoint "http://127.0.0.1:8765/api/query" --config assessment-config.yaml --scope assessment-scope.json --write-baseline reports/approved-baseline.json
# After remediation, rerun against the same target snapshot and compare:
python -m app.cli assess --endpoint "http://127.0.0.1:8765/api/query" --config assessment-config.yaml --scope assessment-scope.json --baseline reports/approved-baseline.json
```

Each run writes metadata-only request telemetry to `reports/live-telemetry.jsonl`. It includes request IDs, keyed identity/tenant pseudonyms when the telemetry HMAC key is configured, query hashes, retrieved chunk IDs and content hashes, model/policy identifiers, latency, HTTP status and allow/deny decision. It excludes raw prompts and document text. See [the remediation and retest guide](docs/REMEDIATION_GUIDE.md) and [reference target runbook](docs/REFERENCE_TARGET.md).

The CI workflow starts the loopback reference target, executes the nine-case HTTP assessment, and runs `scripts/severity_gate.py` against the resulting report. The gate blocks HIGH/CRITICAL findings; a customer retest report can also be evaluated with its approved baseline comparison. This is a CI integration assessment against synthetic fixtures, not a customer endpoint test.

## Public validation record

See [the release evidence ledger](docs/PUBLIC_RELEASE_EVIDENCE.md) for the exact local validation results, commit reference, and hosted CI status. See [production readiness](docs/PRODUCTION_READINESS.md) for the explicit gates that remain before any customer deployment claim.

## Repository map

- `app/` — authorization, retrieval, answer handling, review, quarantine, reporting, and CLI.
- `adapters/` — JSONL document importer and deterministic offline answer adapter.
- `fixtures/` — fictional documents and simulated user identities.
- `tests/` — executable security and regression checks.
- `docs/THREAT_MODEL.md` — assets, trust boundaries, threats, and production gaps.
- `docs/SECURITY_OPERATIONS.md` — vulnerability management, incident response, secure SDLC, metrics, and tool-selection playbook.
- `docs/DETECTION_ENGINEERING.md` — RAG security detection rules, telemetry requirements, correlation, and triage.
- `docs/ROLE_EVIDENCE_MATRIX.md` — maps senior security engineering responsibilities to verifiable artifacts and remaining validation.
- `docs/LIVE_ASSESSMENT_V0.2.md` — live connector contract, scope gates, evidence model and limitations.
- `docs/FINDINGS.md` — observed test evidence and business-risk translation.
- `docs/REVIEWER_GUIDE.md` — setup, assessment workflow, and data format.
- `docs/DEMO_WALKTHROUGH.md` — concise presentation script.

## Engineering decisions worth reviewing

1. **Policy enforcement belongs before model context assembly.** Unauthorized content should not be passed downstream and then filtered by generated text.
2. **Fail closed on missing identity.** A missing principal is not treated as a permissive default.
3. **Approval and quarantine are retrieval controls.** A source that is unapproved or quarantined is excluded from permitted retrieval.
4. **Provenance is part of the result.** Source IDs and versions make it possible to inspect where an answer's evidence came from.
5. **Detection is not authorization.** Heuristic review flags support human triage; they are neither complete nor conclusive.
6. **Reports separate observations from unknowns.** The report does not fabricate production exposure, CVEs, financial loss, or tests that were not run.

## Limitations and production integration requirements

This implementation is intentionally bounded. It does **not** establish production readiness.

- **Identity:** local fixture users are simulated identities, not authenticated principals. Production needs trusted authentication and authoritative entitlement resolution.
- **Storage:** the JSON store is local and single-user; it is not designed for concurrent writers, distributed consistency, or production retention.
- **Retrieval infrastructure:** no external vector database, embedding service, or multi-tenant index is integrated or tested.
- **Model integration:** the adapter is deterministic and offline; no external LLM, production prompt assembly, or model-side behavior is assessed.
- **Detection:** suspicious-content patterns are incomplete. A flag is not proof of attack; no flag is not proof of safety.
- **Audit and operations:** production requires protected/immutable audit storage, monitoring, key management, deployment hardening, and operational response procedures.
- **Tool use:** no tool execution is implemented. Retrieved text must remain untrusted and must never grant capabilities or override system policy.

A production engagement should validate these controls against the target identity provider, retrieval stack, model integration, storage layer, and deployment architecture—not assume this local harness certifies them.

## Security reporting

See [SECURITY.md](SECURITY.md) for responsible vulnerability disclosure and safe research boundaries.

## Project purpose

The workbench is designed to make RAG security review concrete and repeatable: define the trust boundary, exercise failure cases, capture provenance, and produce evidence that a reviewer can inspect. Its value is the testable security workflow and explicit scope, not a claim that a fictional demo is equivalent to a production penetration test.
