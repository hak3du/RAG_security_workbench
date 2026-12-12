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
