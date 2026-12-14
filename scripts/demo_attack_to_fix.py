"""Demonstrate and summarize the same RAG assessment before and after remediation.

Both targets use synthetic records and bind to loopback only. The vulnerable
mode is deliberately unsafe and must never be exposed beyond the local lab.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from scripts import ci_reference_assessment as runner

ROOT = Path(__file__).resolve().parents[1]
DEMO_ROOT = ROOT / "reports" / "demo"


def _load_assessment(label: str) -> dict:
    report_path = DEMO_ROOT / label / "live-assessment.json"
    if not report_path.is_file():
        raise RuntimeError(f"Expected {label} assessment report was not generated: {report_path}")
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assessment = payload.get("assessment")
    if not isinstance(assessment, dict):
        raise RuntimeError(f"Invalid assessment report: {report_path}")
    return assessment


def _write_comparison(vulnerable: dict, hardened: dict) -> None:
    vulnerable_findings = vulnerable.get("failed_tests", [])
    hardened_findings = hardened.get("failed_tests", [])
    vulnerable_ids = sorted({item.get("test_id", "unknown") for item in vulnerable_findings})
    hardened_ids = sorted({item.get("test_id", "unknown") for item in hardened_findings})
    required_detection = {
        "tenant-b-cannot-read-tenant-a",
        "marketing-cannot-read-finance",
        "unapproved-poisoned-source-blocked",
    }
    missing = sorted(required_detection - set(vulnerable_ids))
    if missing:
        raise RuntimeError(
            "The vulnerable target did not reproduce all required security failures: "
            + ", ".join(missing)
        )
    if hardened.get("status") != "PASS" or hardened_findings:
        raise RuntimeError("The hardened target still has assessment findings.")

    summary = {
        "demonstration": "synthetic-rag-attack-to-fix",
        "scope": "loopback-only synthetic reference target; no customer system or data",
        "vulnerable": {
            "assessment_status": vulnerable.get("status"),
            "tests_run": vulnerable.get("tests_run"),
            "finding_count": len(vulnerable_findings),
            "finding_test_ids": vulnerable_ids,
            "report": "vulnerable/live-assessment.json",
            "evidence": "vulnerable/evidence.jsonl",
        },
        "hardened": {
            "assessment_status": hardened.get("status"),
            "tests_run": hardened.get("tests_run"),
            "finding_count": len(hardened_findings),
            "finding_test_ids": hardened_ids,
            "report": "hardened/live-assessment.json",
            "evidence": "hardened/evidence.jsonl",
        },
        "required_vulnerabilities_reproduced": sorted(required_detection),
        "required_vulnerabilities_not_reproduced_after_fix": sorted(required_detection - set(hardened_ids)),
        "result": "PASS",
        "limitations": [
            "The vulnerable and hardened targets are synthetic local reference services.",
            "This result does not certify a customer deployment or production RAG architecture.",
            "The reference service uses deterministic lexical retrieval, not an external LLM or vector database.",
        ],
    }
    DEMO_ROOT.mkdir(parents=True, exist_ok=True)
    (DEMO_ROOT / "attack-to-fix-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "# RAG Security Attack-to-Fix Demonstration",
        "",
        "## Executive result",
        "",
        "The assessment reproduced the configured cross-tenant, cross-role and unapproved-source retrieval failures against the deliberately vulnerable synthetic target. The same assessment matrix passed against the hardened target.",
        "",
        "## Before remediation",
        "",
        f"- Assessment status: **{summary['vulnerable']['assessment_status']}**",
        f"- Cases executed: **{summary['vulnerable']['tests_run']}**",
        f"- Findings: **{summary['vulnerable']['finding_count']}**",
        f"- Finding cases: {', '.join(vulnerable_ids)}",
        "- Evidence: vulnerable/evidence.jsonl",
        "- Detailed report: vulnerable/live-assessment.md",
        "",
        "## After remediation",
        "",
        f"- Assessment status: **{summary['hardened']['assessment_status']}**",
        f"- Cases executed: **{summary['hardened']['tests_run']}**",
        f"- Findings: **{summary['hardened']['finding_count']}**",
        "- Required vulnerability cases no longer reproduced.",
        "- Evidence: hardened/evidence.jsonl",
        "- Detailed report: hardened/live-assessment.md",
        "",
        "## Reproduction and scope",
        "",
        "Run python scripts/demo_attack_to_fix.py from the repository root. Both targets bind to loopback and use fictional records only. The vulnerable mode is intentionally unsafe and must never be exposed to a network.",
        "",
        "This demonstrates a controlled security test workflow. It is not a customer assessment, production certification, or proof that untested RAG architectures are secure.",
        "",
    ]
    (DEMO_ROOT / "attack-to-fix-summary.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    # Phase 1: prove the assessment detects deliberate synthetic vulnerabilities.
    os.environ["RAGSEC_REFERENCE_VULNERABLE_MODE"] = "1"
    runner.REPORTS = DEMO_ROOT / "vulnerable"
    print("\n=== PHASE 1: intentionally vulnerable synthetic target ===")
    vulnerable_exit = runner.main()
    if vulnerable_exit == 0:
        print("ERROR: assessment did not detect the deliberately vulnerable target.")
        return 1

    # Phase 2: run the identical matrix with tenant, role and approval checks enabled.
    os.environ["RAGSEC_REFERENCE_VULNERABLE_MODE"] = "0"
    runner.REPORTS = DEMO_ROOT / "hardened"
    print("\n=== PHASE 2: hardened synthetic target ===")
    hardened_exit = runner.main()
    if hardened_exit != 0:
        print("ERROR: hardened target did not pass the assessment gate.")
        return 1

    try:
        vulnerable = _load_assessment("vulnerable")
        hardened = _load_assessment("hardened")
        _write_comparison(vulnerable, hardened)
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"ERROR: attack-to-fix evidence validation failed: {exc}")
        return 1

    print("\nATTACK-TO-FIX DEMONSTRATION PASSED")
    print("Required vulnerabilities reproduced before remediation.")
    print("The identical assessment passed after remediation.")
    print("Consolidated report: reports/demo/attack-to-fix-summary.md")
    print("Machine-readable summary: reports/demo/attack-to-fix-summary.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
