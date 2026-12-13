import pytest

from scripts.severity_gate import evaluate


def test_severity_gate_fails_on_unbaselined_high():
    passed, findings = evaluate({"assessment": {"failed_tests": [
        {"severity": "HIGH", "test_id": "cross-tenant", "reason": "forbidden_chunk_returned"}
    ]}})
    assert not passed
    assert len(findings) == 1


def test_severity_gate_ignores_existing_baselined_high_when_no_new_finding():
    passed, findings = evaluate({
        "assessment": {"failed_tests": [{"severity": "HIGH", "test_id": "known"}]},
        "retest": {"new_findings": [], "resolved_findings": [], "regression": False},
    })
    assert passed
    assert findings == []


def test_severity_gate_fails_on_new_critical_retest_finding():
    passed, findings = evaluate({
        "assessment": {"failed_tests": []},
        "retest": {"new_findings": [{"severity": "CRITICAL", "test_id": "tenant-break"}]},
    })
    assert not passed
    assert findings[0]["severity"] == "CRITICAL"


def test_severity_gate_rejects_malformed_retest():
    with pytest.raises(ValueError, match="malformed"):
        evaluate({"assessment": {}, "retest": {"new_findings": "no"}})
