"""Run the complete synthetic HTTP assessment locally and write demo reports.

This starts an ephemeral loopback-only reference target, runs the configured
assessment cases, and writes evidence and reports under reports/demo/.
It uses synthetic data and local test credentials only.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("RAGSEC_REPORT_DIR", str(ROOT / "reports" / "demo"))

from scripts.ci_reference_assessment import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
