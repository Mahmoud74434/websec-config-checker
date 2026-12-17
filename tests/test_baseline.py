import json

import pytest

from websec_checker.baseline import compare, ComparisonNotPossible


def report(status, skipped=None, findings=None):
    return {
        "tool": {"name": "websec-config-checker", "version": "1.0.0"},
        "scan": {"target": "http://localhost/", "final_url": "http://localhost/" if status else None,
                 "status_code": 200 if status else None, "started_at": "2026-12-16T00:00:00Z"},
        "enabled_checks": ["HDR-02"], "evaluated_checks": ["HDR-02"] if status else [],
        "skipped_checks": skipped or [], "findings": findings or [],
        "summary": {}, "disclaimer": "", "errors": []
    }


def finding(status):
    return {"finding_id": "HDR-02|http://localhost/|content-security-policy",
            "check_id": "HDR-02", "check_name": "CSP", "status": status,
            "severity": "Medium", "target": "http://localhost/",
            "subject": "content-security-policy", "evidence": "observed",
            "explanation": "observation", "remediation": "fix it",
            "scan_timestamp": "2026-12-16T00:00:00Z"}


def test_baseline_issue_becomes_resolved():
    result = compare(report(True, findings=[finding("FAIL")]),
                     report(True, findings=[finding("PASS")]))
    assert result["counts"]["resolved"] == 1


def test_skipped_current_check_is_not_compared():
    current = report(True, skipped=[{"check_id": "HDR-02", "subject": "content-security-policy",
                                    "reason": "check_failed"}], findings=[])
    result = compare(report(True, findings=[finding("FAIL")]), current)
    assert result["counts"]["not_compared"] == 1
    assert result["counts"]["resolved"] == 0


def test_no_response_cannot_be_compared():
    with pytest.raises(ComparisonNotPossible):
        compare(report(True, findings=[finding("FAIL")]), report(False))
