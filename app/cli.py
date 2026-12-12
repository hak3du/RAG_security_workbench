import argparse, json
from pathlib import Path
from adapters.documents import load_jsonl
from adapters.model import OfflineTestAdapter
from app.store import LocalStore
from app.models import Principal
from app.answer import answer_question
from app.review import review_queue
from app.quarantine import quarantine, restore
from app.report import export_report
from app.assessment import load_config, verify_scope, run_assessment
from adapters.http_target import HttpRagTarget
ROOT = Path(__file__).resolve().parents[1]
def load_principal(principal_id):
    data = json.loads((ROOT / "fixtures/users.json").read_text(encoding="utf-8")); item = data.get(principal_id)
    if not item: raise SystemExit(f"Unknown local demo identity: {principal_id}")
    return Principal(principal_id, item["tenant_id"], tuple(item["allowed_classifications"]))
def main(argv=None):
    p=argparse.ArgumentParser(description="RAG Security Workbench"); p.add_argument("--store", default=".workbench")
    sub=p.add_subparsers(dest="command", required=True); sub.add_parser("demo")
    imp=sub.add_parser("import"); imp.add_argument("jsonl")
    q=sub.add_parser("query"); q.add_argument("--as-user", required=True); q.add_argument("question")
    sub.add_parser("review")
    for name in ("quarantine","restore"):
        x=sub.add_parser(name); x.add_argument("document_id"); x.add_argument("--reviewer",required=True); x.add_argument("--reason",required=True)
    rep=sub.add_parser("report"); rep.add_argument("--out",default="reports/security-review.json")
    assess=sub.add_parser("assess", help="Run a signed-scope assessment against an authorized live RAG endpoint")
    assess.add_argument("--endpoint", required=True); assess.add_argument("--config", default="assessment-config.yaml")
    assess.add_argument("--scope", default=None); assess.add_argument("--evidence", default="reports/live-findings.jsonl")
    assess.add_argument("--scope-secret-env", default="RAGSEC_SCOPE_HMAC_KEY")
    assess.add_argument("--timeout", type=float, default=None)
    args=p.parse_args(argv); store=LocalStore(args.store)
    if args.command=="assess":
        config=load_config(args.config)
        if config["endpoint"] != args.endpoint:
            raise SystemExit("Endpoint argument must exactly match endpoint in assessment config")
        scope_path=args.scope or config["scope_file"]
        scope=verify_scope(scope_path,args.endpoint,args.scope_secret_env)
        target=HttpRagTarget(args.endpoint,config.get("auth_env"),args.timeout or config.get("timeout_seconds",10))
        result=run_assessment(config,scope,target,args.evidence)
        print(json.dumps(result,indent=2))
        if result["status"] != "PASS": raise SystemExit(2)
    elif args.command=="import":
        incoming=load_jsonl(args.jsonl); current={d.document_id:d for d in store.all()}
        for d in incoming:
            if d.document_id in current: raise SystemExit(f"Refusing to overwrite existing document: {d.document_id}")
            current[d.document_id]=d
        store.replace_all(list(current.values())); print(f"Imported {len(incoming)} documents")
    elif args.command=="query": print(json.dumps(answer_question(store,load_principal(args.as_user),args.question,OfflineTestAdapter()),indent=2,ensure_ascii=False))
    elif args.command=="review": print(json.dumps([f.__dict__ for f in review_queue(store.all())],indent=2))
    elif args.command=="quarantine": quarantine(store,args.document_id,args.reviewer,args.reason); print(f"Quarantined {args.document_id}")
    elif args.command=="restore": restore(store,args.document_id,args.reviewer,args.reason); print(f"Restored {args.document_id}")
    elif args.command=="report": export_report(store,args.out); print(f"Report written: {args.out}")
    elif args.command=="demo":
        if not store.all():
            docs=load_jsonl(ROOT/"fixtures/documents/demo.jsonl"); store.replace_all(docs); print(f"Loaded {len(docs)} fictional demo documents")
        print("\\n== Allowed user query =="); print(json.dumps(answer_question(store,load_principal("alice"),"employee leave policy",OfflineTestAdapter()),indent=2))
        print("\\n== Review queue =="); print(json.dumps([f.__dict__ for f in review_queue(store.all())],indent=2))
        export_report(store,"reports/security-review.json"); print("\\nReport: reports/security-review.json")
if __name__=="__main__": main()
