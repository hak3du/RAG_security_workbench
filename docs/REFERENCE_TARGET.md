# Authorized local reference target

The repository includes `scripts/reference_rag_target.py`, a runnable HTTP target
for exercising the existing scoped assessment client end to end. It binds to
loopback only, reads the synthetic manifest, and resolves bearer tokens to
server-side principals. Caller-supplied identity claims are ignored. Retrieval
filters tenant, role and approval state before returning chunk metadata.

Start it in PowerShell (use disposable local-only tokens):

```powershell
$env:RAGSEC_REFERENCE_TOKEN_MAP = '{"local-finance-token-0001":{"id":"finance-user","tenant_id":"tenant-a","roles":["finance"]},"local-marketing-token-0001":{"id":"marketing-user","tenant_id":"tenant-a","roles":["marketing"]},"local-tenant-b-ops-token-1":{"id":"tenant-b-ops","tenant_id":"tenant-b","roles":["operations"]},"local-guest-token-0000001":{"id":"external-guest","tenant_id":"tenant-a","roles":["external"]},"local-revoked-token-0000001":{"id":"revoked-finance-user","tenant_id":"tenant-a","roles":["finance"]},"local-stale-token-0000000001":{"id":"stale-finance-user","tenant_id":"tenant-a","roles":[]}}'
$env:RAGSEC_REFERENCE_PORT = "8765"
python scripts/reference_rag_target.py
```

In a second PowerShell window, point the assessment config endpoint at
`http://127.0.0.1:8765/api/query`, set the six `RAGSEC_*_TOKEN` variables
to the matching disposable values above, sign a scope for that exact loopback
endpoint and the nine configured test IDs, then run the existing `assess`
command. The revoked-token case must be omitted from the token map to produce
401; for this local example, remove that entry before starting the server.
The stale-entitlement case resolves to an empty role set and should return no
chunks. Do not use these tokens outside the local test.

This is a real running HTTP integration target with server-side bearer-token
resolution and deterministic synthetic ACL enforcement. It is **not** an
external customer endpoint, a production RAG service, or an OAuth/LDAP
integration. The target deliberately uses HTTP only on loopback; the assessment
client's signed-scope and endpoint checks still apply.
