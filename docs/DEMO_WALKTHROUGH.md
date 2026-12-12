# Five-minute demo walkthrough

## Objective

Show a reviewer how the workbench tests the RAG security boundary between document retrieval and model-context construction. The demo uses fictional records, fixture identities, and a deterministic offline adapter.

## Before the call

From a fresh clone, run:

```powershell
.\bootstrap.ps1
```

The bootstrap script runs the regression suite before the demo. If setup is already complete, run `python -m pytest` and then `python -m app.cli demo`.

## Suggested five-minute sequence

### 0:00–0:45 — Frame the problem

"RAG systems can expose information when retrieval authorization is weaker than the application's intended access policy. This workbench focuses on the point where documents are selected and passed into answer generation. The core rule is to authorize before context construction."

Clarify that this is a local harness, not a production deployment or live customer assessment.

### 0:45–1:45 — Show an authorized retrieval

```bash
python -m app.cli query --as-user alice "employee leave policy"
```

Point out the permitted answer and its source ID/version. Explain that provenance makes the retrieved evidence inspectable.

### 1:45–2:30 — Show review triage

```bash
python -m app.cli review
```

Explain that suspicious phrases and unapproved status generate review signals. Emphasize that heuristics are incomplete and are not proof of an attack.

### 2:30–3:30 — Show quarantine enforcement

```bash
python -m app.cli quarantine NW-POL-001 --reviewer reviewer-1 --reason "source under investigation"
python -m app.cli query --as-user alice "employee leave policy"
```

Show that a quarantined source is excluded from retrieval. The security control is enforced in the retrieval path, not delegated to the generated answer.

### 3:30–4:15 — Restore with an audit trail

```bash
python -m app.cli restore NW-POL-001 --reviewer reviewer-1 --reason "review complete"
python -m app.cli query --as-user alice "employee leave policy"
```

Explain the explicit state transition and audit record. Restore is a reviewer action, not an automatic consequence of a query.

### 4:15–5:00 — Show the report and tests

```bash
python -m app.cli report --out reports/security-review.json
python -m pytest
```

Point out that the report separates observed findings from untested risks. Mention that an empty audit list is expected if no quarantine or restore event has been generated in the current state.

## Close with the engineering boundary

"The tests establish selected behaviors in this local harness. Before production use, the same properties must be validated against trusted authentication, authoritative entitlements, the real vector database, actual model prompt construction, distributed storage, and protected audit infrastructure."

## Interview prompts

- Why should authorization happen before model-context construction?
- Why are detection heuristics separate from access-control enforcement?
- What evidence does source ID/version provenance provide?
- Which local assumptions would you remove first when integrating a real identity provider and vector database?
- How would you test that no unauthorized text reaches the production model adapter?

## Demo integrity

Do not describe the fixture identities as real authentication, the offline adapter as an LLM, heuristic flags as confirmed attacks, or local tests as a production certification. The credibility of the demonstration depends on being precise about what was and was not tested.
