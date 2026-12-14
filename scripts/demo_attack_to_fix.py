"""Demonstrate cross-boundary retrieval before and after the security fix.

Both targets use synthetic records and bind to loopback only. The vulnerable
mode is deliberately unsafe and must never be exposed beyond the local lab.
"""
from __future__ import annotations

import os
from pathlib import Path

from scripts import ci_reference_assessment as runner

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    # First prove the assessment detects the deliberately vulnerable behavior.
    os.environ["RAGSEC_REFERENCE_VULNERABLE_MODE"] = "1"
    runner.REPORTS = ROOT / "reports" / "demo" / "vulnerable"
    print("\n=== PHASE 1: intentionally vulnerable synthetic target ===")
    vulnerable_exit = runner.main()
    if vulnerable_exit == 0:
        print("ERROR: assessment did not detect the deliberately vulnerable target.")
        return 1

    # Then run the identical assessment matrix with authorization enforced.
    os.environ["RAGSEC_REFERENCE_VULNERABLE_MODE"] = "0"
    runner.REPORTS = ROOT / "reports" / "demo" / "hardened"
    print("\n=== PHASE 2: hardened synthetic target ===")
    hardened_exit = runner.main()
    if hardened_exit != 0:
        print("ERROR: hardened target did not pass the assessment gate.")
        return 1

    print("\nATTACK-TO-FIX DEMONSTRATION PASSED")
    print("The same assessment detected unauthorized retrieval before the fix")
    print("and passed after tenant, role and source-approval enforcement.")
    print("Reports: reports/demo/vulnerable/ and reports/demo/hardened/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
