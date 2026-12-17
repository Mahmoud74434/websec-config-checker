import json

from websec_checker.config import load_config
from websec_checker.checks.headers import run_header_checks


class Record:
    def __init__(self, scheme="https", headers=None, status=200):
        self.scheme = scheme
        self.headers = headers or {}
        self.status_code = status
        self.reason = "OK"
        self.redirect_not_followed = None

    def header_values(self, name):
        return list(self.headers.get(name.lower(), []))

    def header_count(self, name):
        return len(self.header_values(name))


def config(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{}", encoding="utf-8")
    return load_config(path)


def run(tmp_path, record):
    return run_header_checks(record, config(tmp_path), "https://localhost/", "2026-12-16T00:00:00Z")


def test_hsts_missing_fails_and_http_hsts_is_skipped(tmp_path):
    https = run(tmp_path, Record("https"))
    hsts = next(f for f in https.findings if f.check_id == "HDR-01")
    assert hsts.status == "FAIL"
    http = run(tmp_path, Record("http"))
    assert any(s.check_id == "HDR-01" and s.reason == "not_applicable_http" for s in http.skipped)


def test_invalid_hsts_is_gen03_and_skipped(tmp_path):
    result = run(tmp_path, Record(headers={"strict-transport-security": ["max-age=abc"]}))
    assert any(f.check_id == "GEN-03" for f in result.findings)
    assert any(s.check_id == "HDR-01" and s.reason == "check_failed" for s in result.skipped)


def test_csp_risky_keyword_is_review_and_duplicate_is_review(tmp_path):
    result = run(tmp_path, Record(headers={"content-security-policy": ["script-src 'unsafe-inline'"]}))
    assert next(f for f in result.findings if f.check_id == "HDR-02").status == "REVIEW"
    duplicate = run(tmp_path, Record(headers={"x-content-type-options": ["nosniff", "nosniff"]}))
    assert next(f for f in duplicate.findings if f.check_id == "HDR-03").status == "REVIEW"
