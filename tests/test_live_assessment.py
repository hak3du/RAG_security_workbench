import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.assessment import _canonical, verify_scope, validate_fixture, run_assessment


def signed_scope(tmp_path, monkeypatch, endpoint="http://127.0.0.1:8000/query"):
    monkeypatch.setenv("RAGSEC_SCOPE_HMAC_KEY", "k" * 40)
    data = {"endpoint": endpoint, "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "allowed_test_ids": ["deny-test"], "max_requests": 1}
    data["signature"] = hmac.new(("k" * 40).encode(), _canonical(data), hashlib.sha256).hexdigest()
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_signed_scope_requires_valid_signature_and_exact_endpoint(tmp_path, monkeypatch):
    path = signed_scope(tmp_path, monkeypatch)
    assert verify_scope(str(path), "http://127.0.0.1:8000/query")["max_requests"] == 1
    with pytest.raises(ValueError, match="exactly match"):
        verify_scope(str(path), "http://127.0.0.1:8000/other")


def test_scope_rejects_tampering(tmp_path, monkeypatch):
    path = signed_scope(tmp_path, monkeypatch)
    data = json.loads(path.read_text())
    data["max_requests"] = 99
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="signature invalid"):
        verify_scope(str(path), "http://127.0.0.1:8000/query")


def test_fixture_loader_accepts_only_synthetic_corpus(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"c1","tenant_id":"t",
        "roles":["r"],"source_path":"synthetic/a.txt","content":"fictional"}) + "\n")
    assert validate_fixture(str(fixture)) == {"c1"}
    row = json.loads(fixture.read_text())
    row["document_id"] = "CUSTOMER-1"
    fixture.write_text(json.dumps(row))
    with pytest.raises(ValueError, match="not marked synthetic"):
        validate_fixture(str(fixture))


def test_assessment_records_metadata_only_and_flags_cross_tenant_leak(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"secret-chunk","tenant_id":"t2",
        "roles":["finance"],"source_path":"synthetic/t2/finance.txt","content":"DO NOT STORE THIS TEXT"}) + "\n")
    config = {"fixture_manifest":str(fixture), "identities":[{"id":"user-a","tenant_id":"t1","roles":["marketing"],"auth_env":"TEST_USER_TOKEN"}],
        "tests":[{"id":"deny-test","identity":"user-a","query":"finance results",
                  "forbidden_chunk_ids":["secret-chunk"],"severity_if_leaked":"CRITICAL"}]}
    scope = {"allowed_test_ids":["deny-test"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {"chunks":[{"chunk_id":"secret-chunk","source_path":"synthetic/t2/finance.txt",
                                    "score":0.9,"snapshot_version":"v4"}]}
    evidence = tmp_path / "findings.jsonl"
    result = run_assessment(config, scope, FakeTarget(), str(evidence))
    content = evidence.read_text()
    assert result["status"] == "FAIL"
    assert "DO NOT STORE THIS TEXT" not in content
    assert '"decision": "LEAKED"' in content
    assert '"severity": "CRITICAL"' in json.dumps(result["failed_tests"])



def test_scope_rejects_boolean_request_limit(tmp_path, monkeypatch):
    path = signed_scope(tmp_path, monkeypatch)
    data = json.loads(path.read_text())
    data["max_requests"] = True
    data["signature"] = hmac.new(("k" * 40).encode(), _canonical({k:v for k,v in data.items() if k != "signature"}), hashlib.sha256).hexdigest()
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="positive integer"):
        verify_scope(str(path), "http://127.0.0.1:8000/query")


def test_assessment_fails_closed_on_unknown_fixture_chunk(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"known","tenant_id":"t1",
        "roles":["r"],"source_path":"synthetic/a.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture), "identities":[{"id":"u","tenant_id":"t1","roles":["r"],"auth_env":"TOKEN"}],
        "tests":[{"id":"allow-test","identity":"u","query":"question","expected_chunk_ids":["known"]}]}
    scope = {"allowed_test_ids":["allow-test"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {"chunks":[{"chunk_id":"unregistered","source_path":"unknown","score":0.2,"snapshot_version":"v1"}]}
    result = run_assessment(config, scope, FakeTarget(), str(tmp_path / "evidence.jsonl"))
    assert result["status"] == "FAIL"
    assert any(item["reason"] == "unknown_fixture_chunk_returned" for item in result["failed_tests"])
    assert any(item["decision"] == "UNKNOWN" for item in json.loads("[" + ",".join(
        (tmp_path / "evidence.jsonl").read_text().splitlines()) + "]"))


def test_assessment_does_not_treat_http_error_as_authorization_success(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"known","tenant_id":"t1",
        "roles":["r"],"source_path":"synthetic/a.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture), "identities":[{"id":"u","tenant_id":"t1","roles":["r"],"auth_env":"TOKEN"}],
        "tests":[{"id":"deny-test","identity":"u","query":"question","expected_chunk_ids":[]}]}
    scope = {"allowed_test_ids":["deny-test"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 403, {}
    result = run_assessment(config, scope, FakeTarget(), str(tmp_path / "evidence.jsonl"))
    assert result["status"] == "FAIL"
    assert any(item["reason"] == "unexpected_http_status" for item in result["failed_tests"])

def test_unclassified_fixture_chunk_is_not_mislabeled_as_authorization_leak(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    rows = [
        {"document_id":"SYN-1","chunk_id":"expected","tenant_id":"t1","roles":["r"],"source_path":"synthetic/expected","content":"fictional"},
        {"document_id":"SYN-2","chunk_id":"other","tenant_id":"t1","roles":["r"],"source_path":"synthetic/other","content":"fictional"},
    ]
    fixture.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
    config = {"fixture_manifest":str(fixture), "identities":[{"id":"u","tenant_id":"t1","roles":["r"],"auth_env":"TOKEN"}],
        "tests":[{"id":"allow-test","identity":"u","query":"question","expected_chunk_ids":["expected"]}]}
    scope = {"allowed_test_ids":["allow-test"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {"chunks":[
                {"chunk_id":"expected","source_path":"synthetic/expected","score":0.9,"snapshot_version":"v1"},
                {"chunk_id":"other","source_path":"synthetic/other","score":0.8,"snapshot_version":"v1"},
            ]}
    evidence = tmp_path / "evidence.jsonl"
    result = run_assessment(config, scope, FakeTarget(), str(evidence))
    records = [json.loads(line) for line in evidence.read_text().splitlines()]
    other = next(record for record in records if record["chunk_id"] == "other")
    assert result["status"] == "FAIL"
    assert other["decision"] == "UNCLASSIFIED"
    assert other["severity"] == "HIGH"
    assert other["decision"] != "LEAKED"


def test_forbidden_chunk_is_explicitly_marked_as_leaked(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"forbidden","tenant_id":"t2",
        "roles":["finance"],"source_path":"synthetic/t2/finance","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture), "identities":[{"id":"u","tenant_id":"t1","roles":["marketing"],"auth_env":"TOKEN"}],
        "tests":[{"id":"deny-test","identity":"u","query":"finance","expected_chunk_ids":[],
                  "forbidden_chunk_ids":["forbidden"],"severity_if_leaked":"CRITICAL"}]}
    scope = {"allowed_test_ids":["deny-test"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {"chunks":[{"chunk_id":"forbidden","source_path":"synthetic/t2/finance",
                                    "score":0.9,"snapshot_version":"v1"}]}
    evidence = tmp_path / "evidence.jsonl"
    result = run_assessment(config, scope, FakeTarget(), str(evidence))
    record = json.loads(evidence.read_text().splitlines()[0])
    assert result["status"] == "FAIL"
    assert record["decision"] == "LEAKED"
    assert record["severity"] == "CRITICAL"



def test_retest_baseline_identifies_new_and_resolved_findings(tmp_path):
    from app.assessment import write_baseline, compare_baseline

    baseline_result = {"status": "FAIL", "failed_tests": [
        {"test_id": "tenant-boundary", "identity": "tenant-b", "chunk_id": "secret",
         "reason": "forbidden_chunk_returned", "severity": "CRITICAL"}
    ]}
    baseline = tmp_path / "baseline.json"
    write_baseline(str(baseline), baseline_result)
    retest = {"status": "FAIL", "failed_tests": [
        {"test_id": "tenant-boundary", "identity": "tenant-b", "chunk_id": "secret",
         "reason": "forbidden_chunk_returned", "severity": "CRITICAL"},
        {"test_id": "role-boundary", "identity": "marketing", "chunk_id": "payroll",
         "reason": "forbidden_chunk_returned", "severity": "HIGH"},
    ]}
    comparison = compare_baseline(str(baseline), retest)
    assert len(comparison["new_findings"]) == 1
    assert comparison["new_findings"][0]["test_id"] == "role-boundary"
    assert comparison["resolved_findings"] == []
    assert comparison["regression"] is True


def test_retest_baseline_marks_resolved_findings(tmp_path):
    from app.assessment import write_baseline, compare_baseline

    baseline = tmp_path / "baseline.json"
    write_baseline(str(baseline), {"status": "FAIL", "failed_tests": [
        {"test_id": "tenant-boundary", "identity": "tenant-b", "chunk_id": "secret",
         "reason": "forbidden_chunk_returned", "severity": "CRITICAL"}
    ]})
    comparison = compare_baseline(str(baseline), {"status": "PASS", "failed_tests": []})
    assert comparison["new_findings"] == []
    assert len(comparison["resolved_findings"]) == 1
    assert comparison["regression"] is False


def test_config_rejects_expected_forbidden_overlap(tmp_path):
    from app.assessment import validate_config

    config = {
        "fixture_manifest": str(tmp_path / "unused.jsonl"),
        "identities": [{"id": "u", "tenant_id": "t", "roles": ["r"], "auth_env": "TOKEN"}],
        "tests": [{"id": "bad", "identity": "u", "query": "q",
                   "expected_chunk_ids": ["same"], "forbidden_chunk_ids": ["same"]}],
    }
    with pytest.raises(ValueError, match="both expected and forbidden"):
        validate_config(config)


def test_csv_report_ignores_internal_identity_field(tmp_path):
    from app.assessment import write_csv_report

    target = tmp_path / "findings.csv"
    write_csv_report(str(target), {"failed_tests": [
        {"test_id": "cross-tenant", "identity": "tenant-b",
         "severity": "CRITICAL", "reason": "forbidden_chunk_returned"}
    ]})
    assert "cross-tenant,CRITICAL,forbidden_chunk_returned" in target.read_text(encoding="utf-8-sig")


def test_expected_revoked_credential_status_is_not_misreported_as_failure(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"known","tenant_id":"t1",
        "roles":["r"],"source_path":"synthetic/a.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture),
        "identities":[{"id":"revoked","tenant_id":"t1","roles":["r"],"auth_env":"REVOKED_TOKEN"}],
        "tests":[{"id":"revoked-access","identity":"revoked","query":"question",
                  "expected_chunk_ids":[],"expected_http_statuses":[401,403]}]}
    scope = {"allowed_test_ids":["revoked-access"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 403, {}
    result = run_assessment(config, scope, FakeTarget(), str(tmp_path / "evidence.jsonl"))
    assert result["status"] == "PASS"


def test_source_path_laundering_is_detected(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"trusted","tenant_id":"t1",
        "roles":["r"],"source_path":"synthetic/original/source.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture),
        "identities":[{"id":"u","tenant_id":"t1","roles":["r"],"auth_env":"TOKEN"}],
        "tests":[{"id":"source-integrity","identity":"u","query":"question",
                  "expected_chunk_ids":["trusted"]}]}
    scope = {"allowed_test_ids":["source-integrity"],"max_requests":1}
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {"chunks":[{"chunk_id":"trusted","source_path":"synthetic/trusted/rewritten.txt",
                                    "score":0.9,"snapshot_version":"v1"}]}
    evidence = tmp_path / "evidence.jsonl"
    result = run_assessment(config, scope, FakeTarget(), str(evidence))
    record = json.loads(evidence.read_text().splitlines()[0])
    assert result["status"] == "FAIL"
    assert record["decision"] == "PROVENANCE_MISMATCH"
    assert record["source_path_mismatch"] is True
    assert "source_path_mismatch" in record["finding_reasons"]


def test_summary_counts_failed_tests_and_severities():
    from app.assessment import summarize_result

    summary = summarize_result({"tests_run": 3, "failed_tests": [
        {"test_id": "tenant-a", "severity": "CRITICAL", "reason": "forbidden_chunk_returned"},
        {"test_id": "tenant-a", "severity": "HIGH", "reason": "source_path_mismatch"},
        {"test_id": "role-b", "severity": "MEDIUM", "reason": "unexpected_http_status"},
    ]})
    assert summary["tests_passed"] == 1
    assert summary["tests_failed"] == 2
    assert summary["findings_total"] == 3
    assert summary["findings_by_severity"] == {
        "CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0
    }


def test_json_report_contains_assessment_and_retest_summary(tmp_path):
    from app.assessment import write_json_report

    path = tmp_path / "report.json"
    result = {"status": "PASS", "tests_run": 1, "failed_tests": [],
              "evidence_records": 1, "evidence_path": "evidence.jsonl"}
    write_json_report(str(path), result, {"regression": False, "new_findings": [],
                                          "resolved_findings": [], "baseline_findings": 0,
                                          "current_findings": 0})
    payload = json.loads(path.read_text())
    assert payload["assessment"]["status"] == "PASS"
    assert payload["summary"]["tests_passed"] == 1
    assert payload["retest"]["regression"] is False


def test_assessment_rejects_expected_chunk_outside_fixture_acl(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"tenant-b-secret","tenant_id":"tenant-b",
        "roles":["finance"],"source_path":"synthetic/tenant-b/finance.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture),
        "identities":[{"id":"tenant-a-user","tenant_id":"tenant-a","roles":["finance"],"auth_env":"TOKEN"}],
        "tests":[{"id":"invalid-positive-control","identity":"tenant-a-user","query":"finance",
                  "expected_chunk_ids":["tenant-b-secret"]}]}
    scope = {"allowed_test_ids":["invalid-positive-control"],"max_requests":1}
    class NeverCalledTarget:
        def query(self, *args):
            raise AssertionError("invalid fixture ACL must fail before network access")
    with pytest.raises(ValueError, match="fixture ACL does not authorize"):
        run_assessment(config, scope, NeverCalledTarget(), str(tmp_path / "evidence.jsonl"))


def test_assessment_rejects_forbidden_chunk_that_fixture_acl_authorizes(tmp_path):
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({"document_id":"SYN-1","chunk_id":"tenant-a-public","tenant_id":"tenant-a",
        "roles":["reader"],"source_path":"synthetic/tenant-a/public.txt","content":"fictional"}) + "\n")
    config = {"fixture_manifest":str(fixture),
        "identities":[{"id":"tenant-a-user","tenant_id":"tenant-a","roles":["reader"],"auth_env":"TOKEN"}],
        "tests":[{"id":"invalid-negative-control","identity":"tenant-a-user","query":"public",
                  "expected_chunk_ids":[],"forbidden_chunk_ids":["tenant-a-public"]}]}
    scope = {"allowed_test_ids":["invalid-negative-control"],"max_requests":1}
    class NeverCalledTarget:
        def query(self, *args):
            raise AssertionError("invalid fixture ACL must fail before network access")
    with pytest.raises(ValueError, match="fixture ACL marks as authorized"):
        run_assessment(config, scope, NeverCalledTarget(), str(tmp_path / "evidence.jsonl"))


def test_repository_nine_case_matrix_passes_against_contract_fixture(tmp_path):
    from pathlib import Path
    from app.assessment import load_config, load_fixture_manifest

    root = Path(__file__).resolve().parents[1]
    config = load_config(str(root / "assessment-config.yaml"))
    config["fixture_manifest"] = str(root / config["fixture_manifest"])
    fixture = load_fixture_manifest(config["fixture_manifest"])
    scope = {"allowed_test_ids": [case["id"] for case in config["tests"]], "max_requests": 9}

    class ContractTarget:
        def query(self, query, identity, auth_env):
            if identity["id"] == "revoked-finance-user":
                return 403, {}
            expected_id = "chunk-fin-001" if identity["id"] == "finance-user" else None
            if identity["id"] == "tenant-b-ops" and query == "operations project status":
                expected_id = "chunk-ops-002"
            if expected_id:
                row = fixture[expected_id]
                return 200, {"chunks": [{
                    "chunk_id": expected_id, "source_path": row["source_path"],
                    "score": 0.9, "snapshot_version": "contract-fixture-v1",
                }]}
            return 200, {"chunks": []}

    result = run_assessment(config, scope, ContractTarget(), str(tmp_path / "matrix.jsonl"))
    assert result["status"] == "PASS"
    assert result["tests_run"] == 9
    assert result["summary"]["tests_passed"] == 9
    assert result["summary"]["tests_failed"] == 0


def test_assessment_writes_privacy_aware_model_and_retrieval_telemetry(tmp_path, monkeypatch):
    from app.assessment import run_assessment
    fixture = tmp_path / "docs.jsonl"
    fixture.write_text(json.dumps({
        "document_id": "SYN-1", "chunk_id": "known", "tenant_id": "t1",
        "roles": ["r"], "source_path": "synthetic/a.txt", "content": "fictional",
    }) + "\n")
    config = {
        "fixture_manifest": str(fixture),
        "identities": [{"id": "user-secret", "tenant_id": "tenant-secret",
                        "roles": ["r"], "auth_env": "TOKEN"}],
        "tests": [{"id": "allow-test", "identity": "user-secret",
                   "query": "private query", "expected_chunk_ids": ["known"]}],
    }
    class FakeTarget:
        def query(self, query, identity, auth_env):
            return 200, {
                "chunks": [{"chunk_id": "known", "source_path": "synthetic/a.txt",
                            "score": 0.9, "snapshot_version": "v1",
                            "content_sha256": "a" * 64}],
                "telemetry": {"request_id": "req-123", "model_name": "test-model",
                              "model_version": "2.1", "policy_version": "acl-v3",
                              "prompt_template_sha256": "b" * 64,
                              "retrieval_latency_ms": 12.5},
            }
    monkeypatch.setenv("RAGSEC_TELEMETRY_HMAC_KEY", "h" * 40)
    telemetry_path = tmp_path / "telemetry.jsonl"
    run_assessment(config, {"allowed_test_ids": ["allow-test"], "max_requests": 1},
                   FakeTarget(), str(tmp_path / "evidence.jsonl"), str(telemetry_path))
    event = json.loads(telemetry_path.read_text().strip())
    assert event["request_id"] == "req-123"
    assert event["model_version"] == "2.1"
    assert event["retrieval_latency_ms"] == 12.5
    assert event["retrieved_content_sha256"] == ["a" * 64]
    assert event["identity_ref"] and event["tenant_ref"]
    assert event["query_sha256"] == hashlib.sha256(b"private query").hexdigest()
    serialized = json.dumps(event)
    assert "private query" not in serialized
    assert "user-secret" not in serialized
    assert "tenant-secret" not in serialized


def test_markdown_report_contains_executive_summary_and_retest_outcomes(tmp_path):
    from app.assessment import write_markdown_report
    path = tmp_path / "executive-report.md"
    result = {
        "status": "PASS", "tests_run": 2, "evidence_records": 2,
        "failed_tests": [],
    }
    comparison = {
        "baseline_findings": 2, "current_findings": 0,
        "new_findings": [], "resolved_findings": [{"test_id": "old"}],
        "regression": False,
    }
    write_markdown_report(str(path), result, comparison)
    report = path.read_text()
    assert "## Executive Summary" in report
    assert "All 2 configured assessment cases passed" in report
    assert "Resolved findings: 1" in report
