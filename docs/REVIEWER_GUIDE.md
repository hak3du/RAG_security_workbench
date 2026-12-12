# Reviewer guide

## Quick start (Windows)
```powershell
.\bootstrap.ps1
```
## Quick start (macOS/Linux)
```bash
bash bootstrap.sh
```
Bootstrap installs the test dependency, runs regressions, and runs the demo only after success.

## Manual workflow
```bash
python -m app.cli demo
python -m app.cli query --as-user alice "employee leave policy"
python -m app.cli query --as-user bob "finance budget planning"
python -m app.cli review
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "source under investigation"
python -m app.cli query --as-user alice "employee leave policy"
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"
python -m app.cli report --out reports/security-review.json
```

## Import authorized test documents
UTF-8 JSONL, one object per line. Required fields: `document_id`, `tenant_id`, `owner`, `classification`, `version`, `approved` (boolean), `content` (string). Example:
```json
{"document_id":"ACME-POL-01","tenant_id":"acme","owner":"hr","classification":"internal","version":"1","approved":true,"content":"Fictional policy text."}
```
Import with `python -m app.cli import path/to/approved-documents.jsonl`. Use only data you are authorized to assess. IDs must be unique in the local store.

`alice`, `bob`, and `carol` are simulated identities from `fixtures/users.json`, not authenticated users. Do not expose this fixture mechanism as production access control.

The report includes inventory metadata, observed heuristic findings, audit events, untested risks, and recommendations. The offline adapter returns deterministic excerpts; it is not an LLM.
