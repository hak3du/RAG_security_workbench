import json
from pathlib import Path
from dataclasses import asdict
from .review import review_queue

def build_report(store):
    docs = store.all()
    return {"report_type":"local_rag_security_review",
      "scope":{"document_count":len(docs), "tenant_ids":sorted({d.tenant_id for d in docs}), "quarantined_count":sum(d.quarantined for d in docs)},
      "observed_findings":[asdict(f) for f in review_queue(docs)],
      "inventory":[d.public_metadata() for d in docs], "audit_events":store.audit_events(),
      "untested_risks":["Simulated principals are not production authentication.", "The offline adapter is deterministic and is not a language model.",
       "Heuristic content review is incomplete; absence of a flag is not evidence of safety.", "The JSON file store is for single-user local review, not concurrent production workloads.",
       "No external model, vector database, identity provider, or tenant service was tested."],
      "recommendations":["Enforce authorization in a trusted server-side policy layer before retrieval context is constructed.",
       "Derive tenant and permissions from authenticated, authoritative identity claims.",
       "Treat retrieved text as untrusted data; do not allow documents to grant tools or override system policy.",
       "Require reviewer approval and retain immutable audit records for quarantine and restore."]}
def export_report(store, path):
    report = build_report(store); Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
