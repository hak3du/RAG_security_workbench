"""Fail a pipeline on new or unbaselined HIGH/CRITICAL assessment findings."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

BLOCKING = {"HIGH", "CRITICAL"}


def evaluate(report: dict) -> tuple[bool, list[dict]]:
    if not isinstance(report, dict) or not isinstance(report.get("assessment"), dict):
        raise ValueError("Assessment report must contain an assessment object")
    retest = report.get("retest")
    if retest is not None:
        if not isinstance(retest, dict) or not isinstance(retest.get("new_findings"), list):
            raise ValueError("Retest comparison is malformed")
        findings = retest["new_findings"]
    else:
        findings = report["assessment"].get("failed_tests", [])
    blocking = [item for item in findings
                if isinstance(item, dict) and item.get("severity") in BLOCKING]
    return not blocking, blocking


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    try:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        passed, findings = evaluate(report)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"SEVERITY GATE ERROR: {exc}")
        return 2
    if not passed:
        print(f"SEVERITY GATE FAILED: {len(findings)} new/unbaselined HIGH or CRITICAL finding(s)")
        for item in findings:
            print(f"- {item.get('severity')} {item.get('test_id')} {item.get('reason')}")
        return 1
    print("SEVERITY GATE PASSED: no new/unbaselined HIGH or CRITICAL findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
