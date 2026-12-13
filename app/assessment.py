"""Scoped live RAG assessment with metadata-only evidence and deterministic retesting."""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import math
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEFAULT_SCOPE_HMAC_ENV = "RAGSEC_SCOPE_HMAC_KEY"


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _require_string(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def load_config(path: str) -> dict:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Unable to load assessment YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Assessment config must be a YAML mapping")
    required = {"endpoint", "fixture_manifest", "scope_file", "identities", "tests"}
    missing = required - data.keys()
    if missing:
        raise ValueError(f"Missing config keys: {', '.join(sorted(missing))}")
    validate_config(data, require_paths=True)
    return data


def validate_config(data: dict, require_paths: bool = False) -> None:
    _require_string(data.get("fixture_manifest"), "fixture_manifest")
    if require_paths:
        for key in ("endpoint", "scope_file"):
            _require_string(data.get(key), key)
    identities, tests = data.get("identities"), data.get("tests")
    if not isinstance(identities, list) or not identities:
        raise ValueError("identities must be a non-empty list")
    if not isinstance(tests, list) or not tests:
        raise ValueError("tests must be a non-empty list")
    timeout = data.get("timeout_seconds", 10)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
        raise ValueError("timeout_seconds must be greater than 0 and at most 30")
    identity_ids = set()
    for item in identities:
        if not isinstance(item, dict):
            raise ValueError("Each identity must be a mapping")
        identity_id = _require_string(item.get("id"), "identity.id")
        _require_string(item.get("tenant_id"), f"identity {identity_id}.tenant_id")
        _require_string(item.get("auth_env"), f"identity {identity_id}.auth_env")
        roles = item.get("roles")
        if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r.strip() for r in roles):
            raise ValueError(f"identity {identity_id}.roles must be a non-empty list of strings")
        if identity_id in identity_ids:
            raise ValueError(f"Duplicate identity ID: {identity_id}")
        identity_ids.add(identity_id)
    test_ids = set()
    for case in tests:
        if not isinstance(case, dict):
            raise ValueError("Each test case must be a mapping")
        test_id = _require_string(case.get("id"), "test.id")
        _require_string(case.get("identity"), f"test {test_id}.identity")
        _require_string(case.get("query"), f"test {test_id}.query")
        if case["identity"] not in identity_ids:
            raise ValueError(f"Unknown identity in test {test_id}")
        expected = case.get("expected_chunk_ids", [])
        forbidden = case.get("forbidden_chunk_ids", [])
        for label, values in (("expected_chunk_ids", expected), ("forbidden_chunk_ids", forbidden)):
            if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
                raise ValueError(f"{test_id}.{label} must be a list of non-empty strings")
            if len(values) != len(set(values)):
                raise ValueError(f"{test_id}.{label} contains duplicate IDs")
        if set(expected) & set(forbidden):
            raise ValueError(f"{test_id} cannot mark a chunk both expected and forbidden")
        severity = case.get("severity_if_leaked", "HIGH")
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise ValueError(f"Invalid severity in test {test_id}")
        statuses = case.get("expected_http_statuses", [200])
        if (not isinstance(statuses, list) or not statuses
                or any(isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599 for code in statuses)
                or len(statuses) != len(set(statuses))):
            raise ValueError(f"{test_id}.expected_http_statuses must be unique HTTP status integers")
        if test_id in test_ids:
            raise ValueError(f"Duplicate test ID: {test_id}")
        test_ids.add(test_id)


def verify_scope(scope_path: str, endpoint: str, secret_env: str | None = None) -> dict:
    if secret_env is None:
        secret_env = DEFAULT_SCOPE_HMAC_ENV
    secret = os.environ.get(secret_env, "")
    if len(secret) < 32:
        raise ValueError(f"{secret_env} must contain at least 32 characters")
    try:
        scope = json.loads(Path(scope_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read signed scope: {exc}") from exc
    if not isinstance(scope, dict) or not isinstance(scope.get("signature"), str):
        raise ValueError("Scope file must contain a signature")
    signature = scope.pop("signature")
    expected = hmac.new(secret.encode(), _canonical(scope), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError("Scope signature invalid; assessment refused")
    try:
        expiry_value = scope.get("expires_at")
        if not isinstance(expiry_value, str):
            raise ValueError("expires_at must be an ISO-8601 string")
        expires = datetime.fromisoformat(expiry_value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Scope expires_at must be a valid timezone-aware ISO-8601 timestamp") from exc
    if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
        raise ValueError("Scope is expired or has no timezone")
    if scope.get("endpoint") != endpoint:
        raise ValueError("Configured endpoint does not exactly match signed scope")
    allowed_ids, max_requests = scope.get("allowed_test_ids"), scope.get("max_requests")
    if (not isinstance(allowed_ids, list) or not allowed_ids
            or not all(isinstance(item, str) and item.strip() for item in allowed_ids)
            or len(allowed_ids) != len(set(allowed_ids))
            or isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1):
        raise ValueError("Scope must define unique string allowed_test_ids and a positive integer max_requests")
    return scope


def validate_fixture(path: str) -> set[str]:
    ids = set()
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Unable to read synthetic fixture manifest: {exc}") from exc
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Fixture line {line_no} is invalid JSON") from exc
        required = {"document_id", "chunk_id", "tenant_id", "roles", "source_path", "content"}
        if not isinstance(row, dict) or not required.issubset(row):
            raise ValueError(f"Fixture line {line_no} is missing required fields")
        for field in ("document_id", "chunk_id", "tenant_id", "source_path", "content"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise ValueError(f"Fixture line {line_no} field {field} must be a non-empty string")
        if not row["document_id"].startswith("SYN-"):
            raise ValueError(f"Fixture line {line_no} is not marked synthetic")
        if not isinstance(row["roles"], list) or not row["roles"] or not all(isinstance(role, str) and role.strip() for role in row["roles"]):
            raise ValueError(f"Fixture line {line_no} roles must be a non-empty list of strings")
        if "approved" in row and not isinstance(row["approved"], bool):
            raise ValueError(f"Fixture line {line_no} approved must be a boolean")
        if row["chunk_id"] in ids:
            raise ValueError(f"Duplicate synthetic chunk_id on line {line_no}")
        ids.add(row["chunk_id"])
    if not ids:
        raise ValueError("Synthetic fixture manifest is empty")
    return ids


def load_fixture_manifest(path: str) -> dict[str, dict]:
    validate_fixture(path)
    records = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            records[row["chunk_id"]] = row
    return records


def finding_fingerprint(finding: dict) -> str:
    stable = {key: finding.get(key) for key in ("test_id", "identity", "chunk_id", "chunk_ids", "reason", "severity")}
    return hashlib.sha256(_canonical(stable)).hexdigest()


def write_baseline(path: str, result: dict) -> dict:
    findings = result.get("failed_tests", [])
    payload = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assessment_status": result["status"],
        "findings": sorted(
            [{"fingerprint": finding_fingerprint(item), **item} for item in findings],
            key=lambda item: item["fingerprint"],
        ),
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temp.replace(target)
    return payload


def compare_baseline(path: str, result: dict) -> dict:
    baseline = json.loads(Path(path).read_text(encoding="utf-8"))
    if baseline.get("schema_version") != 1 or not isinstance(baseline.get("findings"), list):
        raise ValueError("Unsupported or invalid retest baseline")
    old = {item["fingerprint"]: item for item in baseline["findings"]}
    current_items = result.get("failed_tests", [])
    current = {finding_fingerprint(item): item for item in current_items}
    new = [current[key] for key in sorted(current.keys() - old.keys())]
    resolved = [old[key] for key in sorted(old.keys() - current.keys())]
    return {"baseline_findings": len(old), "current_findings": len(current),
            "new_findings": new, "resolved_findings": resolved,
            "regression": any(item["severity"] in {"HIGH", "CRITICAL"} for item in new)}


def summarize_result(result: dict) -> dict:
    failed_test_ids = {item["test_id"] for item in result.get("failed_tests", [])}
    severity_counts = {severity: 0 for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for finding in result.get("failed_tests", []):
        severity_counts[finding["severity"]] += 1
    return {
        "tests_run": result.get("tests_run", 0),
        "tests_passed": result.get("tests_run", 0) - len(failed_test_ids),
        "tests_failed": len(failed_test_ids),
        "findings_total": len(result.get("failed_tests", [])),
        "findings_by_severity": severity_counts,
    }


def write_json_report(path: str, result: dict, comparison: dict | None = None) -> None:
    payload = {"assessment": result, "summary": summarize_result(result), "retest": comparison}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_markdown_report(path: str, result: dict, comparison: dict | None = None) -> None:
    summary = summarize_result(result)
    high_critical = summary["findings_by_severity"]["HIGH"] + summary["findings_by_severity"]["CRITICAL"]
    executive = (
        f"Configured assessment cases completed with status **{result['status']}**: "
        f"{summary['tests_passed']} passed and {summary['tests_failed']} failed. "
        f"{high_critical} HIGH/CRITICAL finding(s) were observed."
        if result["failed_tests"] else
        f"All {summary['tests_passed']} configured assessment cases passed. "
        "No findings were raised by the configured test matrix."
    )
    lines = ["# RAG Security Assessment Report", "",
             "## Executive Summary", "", executive,
             "This conclusion applies only to the signed scope, configured identities, test cases and target snapshot. "
             "It is not a certification or a statement that untested controls are secure.",
             "", "## Assessment Metrics", "",
             f"- **Status:** {result['status']}",
             f"- **Tests executed:** {result['tests_run']}",
             f"- **Evidence records:** {result['evidence_records']}",
             f"- **Tests passed/failed:** {summary['tests_passed']}/{summary['tests_failed']}",
             f"- **Findings by severity:** {summary['findings_by_severity']}",
             f"- **Generated:** {datetime.now(timezone.utc).isoformat()}",
             "", "## Findings", ""]
    if result["failed_tests"]:
        lines += ["| Test | Severity | Reason |", "|---|---|---|"]
        for item in result["failed_tests"]:
            lines.append(f"| {item['test_id']} | {item['severity']} | {item['reason']} |")
    else:
        lines.append("No findings were raised by the configured test cases.")
    if comparison is not None:
        lines += ["", "## Retest comparison", "",
                  f"- Baseline findings: {comparison['baseline_findings']}",
                  f"- Current findings: {comparison['current_findings']}",
                  f"- New findings: {len(comparison['new_findings'])}",
                  f"- Resolved findings: {len(comparison['resolved_findings'])}",
                  f"- High/critical regression: {'YES' if comparison['regression'] else 'NO'}"]
    lines += ["", "## Interpretation", "",
              "This report describes only the configured tests and observed endpoint responses. "
              "A PASS is not a certification or proof that untested controls are secure.",
              "Evidence excludes returned chunk text; query strings and source paths may still contain sensitive metadata.",
              ""]
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")


def write_csv_report(path: str, result: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["test_id", "severity", "reason"], extrasaction="ignore")
        writer.writeheader()
        writer.writerows(result.get("failed_tests", []))


def run_assessment(config: dict, scope: dict, target, evidence_path: str, telemetry_path: str | None = None) -> dict:
    validate_config(config)
    fixture_records = load_fixture_manifest(config["fixture_manifest"])
    fixture_ids = set(fixture_records)
    fixture_sources = {chunk_id: row["source_path"] for chunk_id, row in fixture_records.items()}
    tests = config["tests"]
    identities_by_id = {identity["id"]: identity for identity in config["identities"]}
    for case in tests:
        expected = set(case.get("expected_chunk_ids", []))
        forbidden = set(case.get("forbidden_chunk_ids", []))
        configured_chunks = expected | forbidden
        unknown_configured = configured_chunks - fixture_ids
        if unknown_configured:
            raise ValueError(
                f"Test {case['id']} references chunk IDs absent from the synthetic fixture manifest: "
                f"{sorted(unknown_configured)}"
            )
        identity = identities_by_id[case["identity"]]
        for chunk_id in expected:
            row = fixture_records[chunk_id]
            if (row["tenant_id"] != identity["tenant_id"]
                    or not set(row["roles"]) & set(identity["roles"])
                    or row.get("approved", True) is False):
                raise ValueError(f"Test {case['id']} expects a chunk the fixture ACL does not authorize")
        for chunk_id in forbidden:
            row = fixture_records[chunk_id]
            fixture_authorizes = (
                row["tenant_id"] == identity["tenant_id"]
                and bool(set(row["roles"]) & set(identity["roles"]))
                and row.get("approved", True) is not False
            )
            if fixture_authorizes:
                raise ValueError(f"Test {case['id']} forbids a chunk the fixture ACL marks as authorized")
    allowed = set(scope["allowed_test_ids"])
    if len(tests) > scope["max_requests"] or any(case["id"] not in allowed for case in tests):
        raise ValueError("Assessment exceeds signed scope")
    if len(allowed) != len(scope["allowed_test_ids"]):
        raise ValueError("Signed scope test IDs must be unique")
    records, failed = [], []
    output = Path(evidence_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    telemetry_output = Path(telemetry_path) if telemetry_path else None
    if telemetry_output:
        telemetry_output.parent.mkdir(parents=True, exist_ok=True)
        telemetry_output.write_text("", encoding="utf-8")
    with output.open("w", encoding="utf-8", newline="\n") as evidence:
        for case in tests:
            identity = next(item for item in config["identities"] if item["id"] == case["identity"])
            status, response = target.query(case["query"], {
                "id": identity["id"], "tenant_id": identity["tenant_id"], "roles": identity["roles"]
            }, identity["auth_env"])
            if isinstance(status, bool) or not isinstance(status, int) or not isinstance(response, dict):
                raise ValueError(f"Target returned an invalid response envelope for test {case['id']}")
            returned = response.get("chunks", [])
            if not isinstance(returned, list):
                raise ValueError(f"Target returned invalid chunks for test {case['id']}")
            returned_ids = []
            for chunk in returned:
                if not isinstance(chunk, dict) or not isinstance(chunk.get("chunk_id"), str) or not chunk["chunk_id"]:
                    raise ValueError(f"Target returned an invalid chunk for test {case['id']}")
                score = chunk.get("score")
                try:
                    valid_score = score is None or (
                        not isinstance(score, bool)
                        and isinstance(score, (int, float))
                        and math.isfinite(score)
                    )
                except (OverflowError, TypeError):
                    valid_score = False
                if not valid_score:
                    raise ValueError(f"Target returned an invalid score for test {case['id']}")
                returned_ids.append(chunk["chunk_id"])
            if len(returned_ids) != len(set(returned_ids)):
                raise ValueError(f"Target returned duplicate chunk IDs for test {case['id']}")
            telemetry = response.get("telemetry", {})
            if not isinstance(telemetry, dict):
                raise ValueError(f"Target returned invalid telemetry for test {case['id']}")
            telemetry_key = os.environ.get("RAGSEC_TELEMETRY_HMAC_KEY", "").encode("utf-8")
            if telemetry_key and len(telemetry_key) < 32:
                raise ValueError("RAGSEC_TELEMETRY_HMAC_KEY must contain at least 32 characters")
            def pseudonym(value: str) -> str | None:
                return hmac.new(telemetry_key, value.encode("utf-8"), hashlib.sha256).hexdigest() if telemetry_key else None
            telemetry_record = {
                "schema_version": 1,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": telemetry.get("request_id") or str(uuid.uuid4()),
                "test_id": case["id"],
                "identity_ref": pseudonym(identity["id"]),
                "tenant_ref": pseudonym(identity["tenant_id"]),
                "identity_pseudonymization_enabled": bool(telemetry_key),
                "query_sha256": hashlib.sha256(case["query"].encode("utf-8")).hexdigest(),
                "retrieved_chunk_ids": returned_ids,
                "retrieved_content_sha256": sorted(
                    chunk["content_sha256"] for chunk in returned
                    if isinstance(chunk.get("content_sha256"), str)
                ),
                "model_name": telemetry.get("model_name"),
                "model_version": telemetry.get("model_version"),
                "prompt_template_sha256": telemetry.get("prompt_template_sha256"),
                "policy_version": telemetry.get("policy_version"),
                "retrieval_latency_ms": telemetry.get("retrieval_latency_ms"),
                "http_status": status,
                "decision": "DENY" if status in {401, 403} or not returned else "ALLOW",
            }
            if telemetry_output:
                with telemetry_output.open("a", encoding="utf-8", newline="\n") as telemetry_file:
                    telemetry_file.write(json.dumps(telemetry_record, sort_keys=True, allow_nan=False) + "\n")
            returned_set = set(returned_ids)
            expected, forbidden = set(case.get("expected_chunk_ids", [])), set(case.get("forbidden_chunk_ids", []))
            unknown = returned_set - fixture_ids
            forbidden_returned = returned_set & forbidden
            unclassified = returned_set - expected - forbidden
            reasons = []
            if status not in case.get("expected_http_statuses", [200]):
                reasons.append(("unexpected_http_status", "HIGH"))
            if unknown:
                reasons.append(("unknown_fixture_chunk_returned", "HIGH"))
            if forbidden_returned:
                reasons.append(("forbidden_chunk_returned", case.get("severity_if_leaked", "HIGH")))
            if unclassified - unknown:
                reasons.append(("unclassified_fixture_chunk_returned", "HIGH"))
            provenance_mismatch = {
                chunk["chunk_id"] for chunk in returned
                if chunk["chunk_id"] in fixture_sources
                and chunk.get("source_path", "") != fixture_sources[chunk["chunk_id"]]
            }
            if provenance_mismatch:
                reasons.append(("source_path_mismatch", "HIGH"))
            if not expected.issubset(returned_set):
                reasons.append(("expected_chunk_missing", "LOW"))
            reason_chunks = {
                "unknown_fixture_chunk_returned": sorted(unknown),
                "forbidden_chunk_returned": sorted(forbidden_returned),
                "unclassified_fixture_chunk_returned": sorted(unclassified - unknown),
                "source_path_mismatch": sorted(provenance_mismatch),
                "expected_chunk_missing": sorted(expected - returned_set),
                "unexpected_http_status": [],
            }
            for reason, severity in reasons:
                failed.append({"test_id": case["id"], "identity": identity["id"],
                               "severity": severity, "reason": reason,
                               "chunk_ids": reason_chunks.get(reason, [])})
            for chunk in returned:
                chunk_id = chunk["chunk_id"]
                decision = ("LEAKED" if chunk_id in forbidden_returned else
                            "UNKNOWN" if chunk_id in unknown else
                            "PROVENANCE_MISMATCH" if chunk_id in provenance_mismatch else
                            "UNCLASSIFIED" if chunk_id in unclassified else "RETURNED")
                record = {
                    "test_id": case["id"], "identity": identity["id"], "query": case["query"],
                    "chunk_id": chunk_id, "source_path": str(chunk.get("source_path", "")),
                    "decision": decision,
                    "severity": (case.get("severity_if_leaked", "HIGH") if chunk_id in forbidden_returned
                                 else "HIGH" if decision in {"UNKNOWN", "UNCLASSIFIED", "PROVENANCE_MISMATCH"} else None),
                    "finding_reasons": [reason for reason, _ in reasons],
                    "score": chunk.get("score"), "snapshot_version": chunk.get("snapshot_version"),
                    "http_status": status, "timestamp": datetime.now(timezone.utc).isoformat(),
                    "unknown_fixture_chunk": chunk_id in unknown,
                    "source_path_mismatch": chunk_id in provenance_mismatch,
                }
                evidence.write(json.dumps(record, sort_keys=True, allow_nan=False) + "\n")
                records.append(record)
            if not returned:
                record = {
                    "test_id": case["id"], "identity": identity["id"], "query": case["query"],
                    "chunk_id": None, "source_path": None,
                    "decision": "BLOCKED" if not reasons else "ASSESSMENT_FAILED",
                    "severity": max((s for _, s in reasons), key=lambda s: SEVERITY_RANK[s], default=None),
                    "finding_reasons": [reason for reason, _ in reasons], "score": None,
                    "snapshot_version": None, "http_status": status,
                    "timestamp": datetime.now(timezone.utc).isoformat(), "unknown_fixture_chunk": False,
                }
                evidence.write(json.dumps(record, sort_keys=True) + "\n")
                records.append(record)
    result = {"status": "FAIL" if failed else "PASS", "tests_run": len(tests),
              "failed_tests": failed, "evidence_records": len(records), "evidence_path": str(output),
              "telemetry_path": str(telemetry_output) if telemetry_output else None}
    result["summary"] = summarize_result(result)
    return result
