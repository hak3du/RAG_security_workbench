import json

import pytest

from scripts import demo_attack_to_fix as demo


def test_attack_to_fix_summary_requires_findings_before_and_clean_result_after(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "DEMO_ROOT", tmp_path)
    vulnerable = {
        "status": "FAIL",
        "tests_run": 9,
        "failed_tests": [
            {"test_id": "tenant-b-cannot-read-tenant-a", "severity": "CRITICAL"},
            {"test_id": "marketing-cannot-read-finance", "severity": "HIGH"},
            {"test_id": "unapproved-poisoned-source-blocked", "severity": "HIGH"},
        ],
    }
    hardened = {"status": "PASS", "tests_run": 9, "failed_tests": []}

    demo._write_comparison(vulnerable, hardened)

    summary = json.loads((tmp_path / "attack-to-fix-summary.json").read_text())
    assert summary["result"] == "PASS"
    assert summary["vulnerable"]["finding_count"] == 3
    assert summary["hardened"]["finding_count"] == 0
    assert (tmp_path / "attack-to-fix-summary.md").is_file()


def test_attack_to_fix_summary_rejects_missing_vulnerability_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "DEMO_ROOT", tmp_path)
    vulnerable = {
        "status": "FAIL",
        "tests_run": 9,
        "failed_tests": [{"test_id": "tenant-b-cannot-read-tenant-a", "severity": "CRITICAL"}],
    }
    hardened = {"status": "PASS", "tests_run": 9, "failed_tests": []}

    with pytest.raises(RuntimeError, match="did not reproduce"):
        demo._write_comparison(vulnerable, hardened)
