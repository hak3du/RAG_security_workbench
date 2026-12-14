"""Run the nine-case assessment against the loopback reference target in CI."""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from adapters.http_target import HttpRagTarget
from app.assessment import (
    _canonical, load_config, run_assessment, verify_scope,
    write_csv_report, write_json_report, write_markdown_report,
)
from scripts.reference_rag_target import build_server
from scripts.severity_gate import evaluate

ROOT = Path(__file__).resolve().parents[1]
REPORTS = Path(os.environ.get("RAGSEC_REPORT_DIR", str(ROOT / "reports" / "ci"))).resolve()


def main() -> int:
    config = load_config(str(ROOT / "assessment-config.yaml"))
    token_map = {}
    tokens = {}
    for identity in config["identities"]:
        token = f"ci-{identity['id']}-opaque-token-000000"
        tokens[identity["id"]] = token
        roles = [] if identity["id"] == "stale-finance-user" else identity["roles"]
        if identity["id"] != "revoked-finance-user":
            token_map[token] = {
                "id": identity["id"], "tenant_id": identity["tenant_id"], "roles": roles,
            }
        os.environ[identity["auth_env"]] = token
    os.environ["RAGSEC_REFERENCE_TOKEN_MAP"] = json.dumps(token_map)
    os.environ["RAGSEC_SCOPE_HMAC_KEY"] = "ci-scope-key-" + ("s" * 40)
    os.environ["RAGSEC_TELEMETRY_HMAC_KEY"] = "ci-telemetry-key-" + ("t" * 40)

    server = build_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}/api/query"
        config["endpoint"] = endpoint
        scope = {
            "endpoint": endpoint,
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            "allowed_test_ids": [case["id"] for case in config["tests"]],
            "max_requests": len(config["tests"]),
        }
        import hashlib
        import hmac
        secret = os.environ["RAGSEC_SCOPE_HMAC_KEY"].encode()
        scope["signature"] = hmac.new(secret, _canonical(scope), hashlib.sha256).hexdigest()
        scope_path = REPORTS / "ci-scope.json"
        REPORTS.mkdir(parents=True, exist_ok=True)
        scope_path.write_text(json.dumps(scope, indent=2), encoding="utf-8")
        verified_scope = verify_scope(str(scope_path), endpoint)
        result = run_assessment(
            config, verified_scope, HttpRagTarget(endpoint),
            str(REPORTS / "evidence.jsonl"), str(REPORTS / "telemetry.jsonl"),
        )
        write_json_report(str(REPORTS / "live-assessment.json"), result)
        write_markdown_report(str(REPORTS / "live-assessment.md"), result)
        write_csv_report(str(REPORTS / "live-assessment.csv"), result)
        passed, blocking = evaluate({"assessment": result})
        print(json.dumps({"assessment_status": result["status"],
                          "tests_run": result["tests_run"],
                          "findings": result["failed_tests"],
                          "severity_gate_passed": passed}, indent=2))
        if result["status"] != "PASS" or not passed:
            return 1
        return 0
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
