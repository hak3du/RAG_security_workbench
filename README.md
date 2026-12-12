# RAG Security Workbench

A local, evidence-led workbench for reviewing document-level authorization, cross-tenant isolation, suspicious-source triage, quarantine, and retrieval provenance in a fictional RAG knowledge base.

**This is a security review harness, not a production RAG service, real identity provider, or prompt-injection detector.** It uses a deterministic offline adapter rather than an external LLM. Fictional demo identities are not authentication.

## Capabilities
- Import approved local documents from JSONL with tenant, owner, classification, version, approval state, and content.
- Resolve simulated identities from a local fixture and fail closed on missing identity.
- Enforce tenant, classification, approval, and quarantine checks before content is passed to the answer adapter.
- Return source IDs and versions with deterministic offline excerpts, or an explicit no-authorized-source result.
- Flag suspicious phrases and unapproved documents for human review; flags are heuristic and incomplete.
- Quarantine and explicitly restore documents with reviewer, reason, version, and timestamp in an audit log.
- Export a JSON report separating observed findings from untested risks.

## Quick start
Windows PowerShell:
```powershell
.\bootstrap.ps1
```
macOS/Linux:
```bash
bash bootstrap.sh
```
Both scripts run tests first and stop before the demo if verification fails. Python 3.10+ required.

## Useful commands
```bash
python -m app.cli demo
python -m app.cli query --as-user alice "employee leave policy"
python -m app.cli query --as-user bob "finance budget planning"
python -m app.cli review
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "investigation"
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"
python -m app.cli report --out reports/security-review.json
```

## Repository map
`app/` authorization, retrieval, answer, review, quarantine, reporting, CLI; `adapters/` JSONL importer and offline adapter; `fixtures/` fictional docs and identities; `tests/` regression suite; `docs/` threat model, reviewer guide, findings; `.github/workflows/` CI gate.

## Boundaries and limitations
- Fixture identities are a demo convenience. Production requires trusted authentication and an authoritative permission source; client-supplied role names are not authentication.
- JSON file store is single-user/local, not designed for concurrent writers or distributed consistency.
- Offline adapter is not a language model. No external model or vector database is integrated.
- Suspicious-content patterns are incomplete. A flag is not proof of attack; no flag is not proof of safety.
- No tool execution is implemented. Retrieved text must remain untrusted and must never grant capabilities or override system policy.
- Reports do not invent dollar exposure, CVEs, affected versions, or production test results.

See `docs/THREAT_MODEL.md`, `docs/REVIEWER_GUIDE.md`, and `docs/FINDINGS.md`.
