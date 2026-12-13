import argparse
import json
from pathlib import Path

from adapters.documents import load_jsonl
from adapters.model import OfflineTestAdapter
from app.store import LocalStore
from app.models import Principal
from app.answer import answer_question
from app.review import review_queue
from app.quarantine import quarantine, restore
from app.report import export_report
from app.assessment import (
    load_config, verify_scope, run_assessment, compare_baseline,
    write_baseline, write_markdown_report, write_csv_report, write_json_report,
)
from adapters.http_target import HttpRagTarget

ROOT = Path(__file__).resolve().parents[1]


def load_principal(principal_id):
    data = json.loads((ROOT / "fixtures/users.json").read_text(encoding="utf-8"))
    item = data.get(principal_id)
    if not item:
        raise SystemExit(f"Unknown local demo identity: {principal_id}")
    return Principal(principal_id, item["tenant_id"], tuple(item["allowed_classifications"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description="RAG Security Workbench")
    parser.add_argument("--store", default=".workbench")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo")
    imp = sub.add_parser("import")
    imp.add_argument("jsonl")
    query = sub.add_parser("query")
    query.add_argument("--as-user", required=True)
    query.add_argument("question")
    sub.add_parser("review")
    for name in ("quarantine", "restore"):
        action = sub.add_parser(name)
        action.add_argument("document_id")
        action.add_argument("--reviewer", required=True)
        action.add_argument("--reason", required=True)
    report = sub.add_parser("report")
    report.add_argument("--out", default="reports/security-review.json")
    assess = sub.add_parser("assess", help="Run a signed-scope assessment against an authorized live RAG endpoint")
    assess.add_argument("--endpoint", required=True)
    assess.add_argument("--config", default="assessment-config.yaml")
    assess.add_argument("--scope", default=None)
    assess.add_argument("--evidence", default="reports/live-findings.jsonl")
    assess.add_argument("--telemetry", default="reports/live-telemetry.jsonl")
    assess.add_argument("--scope-secret-env", default="RAGSEC_SCOPE_HMAC_KEY")
    assess.add_argument("--timeout", type=float, default=None)
    assess.add_argument("--baseline", help="Compare current findings with a prior JSON baseline")
    assess.add_argument("--write-baseline", help="Write/replace the retest baseline after this run")
    assess.add_argument("--report-md", default="reports/live-assessment.md")
    assess.add_argument("--report-csv", default="reports/live-assessment.csv")
    assess.add_argument("--report-json", default="reports/live-assessment.json")
    args = parser.parse_args(argv)

    # The live assessment path must not create or mutate the local demo store.
    if args.command == "assess":
        if args.baseline and args.write_baseline:
            raise SystemExit("Use either --baseline or --write-baseline in one run, not both")
        config = load_config(args.config)
        if config["endpoint"] != args.endpoint:
            raise SystemExit("Endpoint argument must exactly match endpoint in assessment config")
        scope_path = args.scope or config["scope_file"]
        scope = verify_scope(scope_path, args.endpoint, args.scope_secret_env)
        timeout = args.timeout if args.timeout is not None else config.get("timeout_seconds", 10)
        target = HttpRagTarget(args.endpoint, timeout=timeout)
        result = run_assessment(config, scope, target, args.evidence, args.telemetry)
        comparison = compare_baseline(args.baseline, result) if args.baseline else None
        write_markdown_report(args.report_md, result, comparison)
        write_csv_report(args.report_csv, result)
        write_json_report(args.report_json, result, comparison)
        if args.write_baseline:
            write_baseline(args.write_baseline, result)
        output = {"assessment": result, "retest": comparison,
                  "reports": {"markdown": args.report_md, "csv": args.report_csv, "json": args.report_json,\n                              "telemetry": args.telemetry}}
        print(json.dumps(output, indent=2))
        gate_failed = comparison["regression"] if comparison is not None else result["status"] != "PASS"
        if gate_failed:
            raise SystemExit(2)
        return

    store = LocalStore(args.store)
    if args.command == "import":
        incoming = load_jsonl(args.jsonl)
        current = {document.document_id: document for document in store.all()}
        for document in incoming:
            if document.document_id in current:
                raise SystemExit(f"Refusing to overwrite existing document: {document.document_id}")
            current[document.document_id] = document
        store.replace_all(list(current.values()))
        print(f"Imported {len(incoming)} documents")
    elif args.command == "query":
        print(json.dumps(answer_question(store, load_principal(args.as_user), args.question,
                                         OfflineTestAdapter()), indent=2, ensure_ascii=False))
    elif args.command == "review":
        print(json.dumps([finding.__dict__ for finding in review_queue(store.all())], indent=2))
    elif args.command == "quarantine":
        quarantine(store, args.document_id, args.reviewer, args.reason)
        print(f"Quarantined {args.document_id}")
    elif args.command == "restore":
        restore(store, args.document_id, args.reviewer, args.reason)
        print(f"Restored {args.document_id}")
    elif args.command == "report":
        export_report(store, args.out)
        print(f"Report written: {args.out}")
    elif args.command == "demo":
        if not store.all():
            documents = load_jsonl(ROOT / "fixtures/documents/demo.jsonl")
            store.replace_all(documents)
            print(f"Loaded {len(documents)} fictional demo documents")
        print("\n== Allowed user query ==")
        print(json.dumps(answer_question(store, load_principal("alice"),
                                         "employee leave policy", OfflineTestAdapter()), indent=2))
        print("\n== Review queue ==")
        print(json.dumps([finding.__dict__ for finding in review_queue(store.all())], indent=2))
        export_report(store, "reports/security-review.json")
        print("\nReport: reports/security-review.json")


if __name__ == "__main__":
    main()
