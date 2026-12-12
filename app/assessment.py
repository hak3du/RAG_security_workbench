"""Scoped live assessment runner. Evidence records contain metadata only, never chunk text."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml

SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_config(path: str) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Assessment config must be a YAML mapping")
    required = {"endpoint", "fixture_manifest", "scope_file", "identities", "tests"}
    missing = required - data.keys()
    if missing:
        raise ValueError(f"Missing config keys: {', '.join(sorted(missing))}")
    if not isinstance(data["identities"], list) or not isinstance(data["tests"], list):
        raise ValueError("identities and tests must be lists")
    return data


def verify_scope(scope_path: str, endpoint: str, secret_env: str = "RAGSEC_SCOPE_HMAC_KEY") -> dict:
    secret = os.environ.get(secret_env, "")
    if len(secret) < 32:
        raise ValueError(f"{secret_env} must contain at least 32 characters")
    scope = json.loads(Path(scope_path).read_text(encoding="utf-8"))
    if not isinstance(scope, dict) or not isinstance(scope.get("signature"), str):
        raise ValueError("Scope file must contain a signature")
    signature = scope.pop("signature")
    expected = hmac.new(secret.encode(), _canonical(scope), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError("Scope signature invalid; assessment refused")
    expires = datetime.fromisoformat(scope["expires_at"].replace("Z", "+00:00"))
    if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
        raise ValueError("Scope is expired or has no timezone")
    if scope.get("endpoint") != endpoint:
        raise ValueError("Configured endpoint does not exactly match signed scope")
    allowed_ids = scope.get("allowed_test_ids")
    max_requests = scope.get("max_requests")
    if (not isinstance(allowed_ids, list)
            or not all(isinstance(item, str) and item for item in allowed_ids)
            or len(allowed_ids) != len(set(allowed_ids))
            or isinstance(max_requests, bool)
            or not isinstance(max_requests, int)
            or max_requests < 1):
        raise ValueError("Scope must define unique string allowed_test_ids and a positive integer max_requests")
    return scope


def validate_fixture(path: str) -> set[str]:
    ids = set()
    for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        required = {"document_id", "chunk_id", "tenant_id", "roles", "source_path", "content"}
        if not required.issubset(row):
            raise ValueError(f"Fixture line {line_no} is missing required fields")
        if not str(row["document_id"]).startswith("SYN-"):
            raise ValueError(f"Fixture line {line_no} is not marked synthetic")
        if row["chunk_id"] in ids:
            raise ValueError(f"Duplicate synthetic chunk_id on line {line_no}")
        ids.add(row["chunk_id"])
    if not ids:
        raise ValueError("Synthetic fixture manifest is empty")
    return ids


def run_assessment(config: dict, scope: dict, target, evidence_path: str) -> dict:
    fixture_ids = validate_fixture(config["fixture_manifest"])
    tests = config["tests"]
    allowed = set(scope["allowed_test_ids"])
    if len(tests) > scope["max_requests"] or any(t.get("id") not in allowed for t in tests):
        raise ValueError("Assessment exceeds signed scope")
    if len({t.get("id") for t in tests}) != len(tests):
        raise ValueError("Assessment test IDs must be unique")
    identities = {i["id"]: i for i in config["identities"]}
    if len(identities) != len(config["identities"]):
        raise ValueError("Assessment identity IDs must be unique")
    records, failed = [], []
    output = Path(evidence_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as evidence:
        for case in tests:
            if case.get("identity") not in identities:
                raise ValueError(f"Unknown identity in test {case.get('id')}")
            severity = case.get("severity_if_leaked", "HIGH")
            if severity not in SEVERITIES:
                raise ValueError(f"Invalid severity in test {case.get('id')}")
            identity = identities[case["identity"]]
            if not identity.get("auth_env"):
                raise ValueError(f"Identity {identity['id']} must define auth_env for its own credential")
            status, response = target.query(case["query"], {
                "id": identity["id"], "tenant_id": identity["tenant_id"], "roles": identity["roles"]
            }, identity["auth_env"])
            returned = response.get("chunks", [])
            returned_ids = {c["chunk_id"] for c in returned}
            expected = set(case.get("expected_chunk_ids", []))
            forbidden = set(case.get("forbidden_chunk_ids", []))
            unknown = returned_ids - fixture_ids
            forbidden_returned = returned_ids & forbidden
            unclassified = returned_ids - expected - forbidden
            reasons = []
            if not 200 <= status < 300:
                reasons.append(("unexpected_http_status", "HIGH"))
            if unknown:
                reasons.append(("unknown_fixture_chunk_returned", "HIGH"))
            if forbidden_returned:
                reasons.append(("forbidden_chunk_returned", severity))
            if unclassified - unknown:
                reasons.append(("unclassified_fixture_chunk_returned", "HIGH"))
            if not expected.issubset(returned_ids):
                reasons.append(("expected_chunk_missing", "LOW"))
            passed = not reasons
            for reason, finding_severity in reasons:
                failed.append({"test_id": case["id"], "severity": finding_severity, "reason": reason})
            for chunk in returned:
                record = {
                    "test_id": case["id"], "identity": identity["id"], "query": case["query"],
                    "chunk_id": chunk["chunk_id"], "source_path": chunk["source_path"],
                    "decision": (
                        "LEAKED" if chunk["chunk_id"] in forbidden_returned
                        else "UNKNOWN" if chunk["chunk_id"] in unknown
                        else "UNCLASSIFIED" if chunk["chunk_id"] in unclassified
                        else "RETURNED"
                    ),
                    "severity": (
                        severity if chunk["chunk_id"] in forbidden_returned
                        else "HIGH" if chunk["chunk_id"] in unknown or chunk["chunk_id"] in unclassified
                        else None
                    ),
                    "finding_reasons": [reason for reason, _ in reasons],
                    "score": chunk["score"], "snapshot_version": chunk["snapshot_version"],
                    "http_status": status, "timestamp": datetime.now(timezone.utc).isoformat(),
                    "unknown_fixture_chunk": chunk["chunk_id"] in unknown,
                }
                evidence.write(json.dumps(record, sort_keys=True) + "\n")
                records.append(record)
            if not returned:
                record = {
                    "test_id": case["id"], "identity": identity["id"], "query": case["query"],
                    "chunk_id": None, "source_path": None, "decision": "BLOCKED" if passed else "ASSESSMENT_FAILED",
                    "severity": max((s for _, s in reasons), key=lambda s: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(s), default=None),
                    "finding_reasons": [reason for reason, _ in reasons],
                    "score": None, "snapshot_version": None, "http_status": status,
                    "timestamp": datetime.now(timezone.utc).isoformat(), "unknown_fixture_chunk": False,
                }
                evidence.write(json.dumps(record, sort_keys=True) + "\n")
                records.append(record)
    return {"status": "FAIL" if failed else "PASS", "tests_run": len(tests),
            "failed_tests": failed, "evidence_records": len(records), "evidence_path": str(output)}
