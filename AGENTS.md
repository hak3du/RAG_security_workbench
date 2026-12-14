# Repository agent instructions

## Mission
Help maintain this repository as an evidence-led RAG security assessment workbench. Preserve its existing scope and make engineering work reproducible, reviewable, and safe.

## Non-invasive default
- Begin with read-only inspection. Identify the current branch, working-tree state, project structure, relevant tests, and existing documentation before proposing changes.
- Do not assume the remote default branch reflects a developer's active local work.
- Do not overwrite, reset, reformat, delete, or regenerate existing files merely to make a task easier.
- Do not modify application source, configuration, dependencies, fixtures, CI, or deployment behaviour unless the user explicitly requests that implementation.
- Prefer isolated, additive documentation or skill changes when the request is about process or agent guidance.
- Make the smallest coherent change. Explain the exact files changed and why.
- Never claim a command, test, scan, deployment, or assessment ran unless its output was actually observed.

## Security and authorization
- Treat all target systems as untrusted and potentially sensitive.
- Live assessments are permitted only against the exact endpoint and test scope explicitly authorized by the system owner. Follow the repository's signed-scope controls; never bypass them.
- Never invent authorization, expand an approved endpoint, increase request limits, or extend scope.
- Never expose bearer tokens, HMAC keys, credentials, customer data, retrieved chunk text, or secrets in logs, reports, commits, or responses.
- Prefer synthetic fixtures and local tests. Do not contact external targets during routine review.
- Treat heuristic review flags as triage signals, not proof of maliciousness.
- Do not weaken a security gate to make a test pass.

## Engineering workflow
1. Read the relevant implementation, tests, configuration, and docs before recommending a change.
2. State the observed behaviour and evidence; distinguish facts from hypotheses.
3. Propose a minimal change and identify regression risks.
4. Implement only within the user's requested scope.
5. Run focused tests, then the relevant full suite and static checks when available.
6. Report exact commands, observed outcomes, limitations, and unverified areas.
7. Do not label the project production-ready solely because tests pass. Assess deployment, identity integration, secrets, monitoring, resilience, operational ownership, and threat coverage separately.

## Project-specific context
The README describes a local security review harness with a deterministic offline adapter and a scoped HTTP connector. It is not, by itself, a production RAG service, identity provider, vector database, external LLM integration, or comprehensive prompt-injection detector. Preserve these scope statements unless implementation and evidence genuinely change them.

## Specialist skills
Use the relevant instructions in `.agents/skills/`:
- `architecture-review` for read-only system mapping and design review.
- `rag-security-assessment` for RAG trust-boundary and authorization analysis.
- `test-release-evidence` for test execution, release gates, and evidence reporting.
