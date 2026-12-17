import json

from websec_checker.config import load_config
from websec_checker.checks.cookies import run_cookie_checks


class Record:
    def __init__(self, cookies=None, scheme="https"):
        self.set_cookie_headers = cookies or []
        self.scheme = scheme


def config(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{}", encoding="utf-8")
    return load_config(path)


def run(tmp_path, cookies, scheme="https"):
    return run_cookie_checks(Record(cookies, scheme), config(tmp_path), "https://localhost/", "2026-12-16T00:00:00Z")


def test_no_cookie_has_ck00_pass(tmp_path):
    result = run(tmp_path, [])
    assert any(f.check_id == "CK-00" and f.status == "PASS" for f in result.findings)


def test_cookie_value_never_appears_in_findings(tmp_path):
    result = run(tmp_path, ["session=secret-value; Path=/; Secure; HttpOnly; SameSite=Lax"])
    assert all("secret-value" not in f.evidence for f in result.findings)


def test_duplicate_cookie_name_and_path_get_separate_findings(tmp_path):
    result = run(tmp_path, [
        "session=first; Path=/; Secure",
        "session=second; Path=/",
    ])
    secure_findings = [f for f in result.findings if f.check_id == "CK-01"]
    assert [f.status for f in secure_findings] == ["PASS", "FAIL"]
    assert len({f.finding_id for f in secure_findings}) == 2
    assert all("first" not in f.evidence and "second" not in f.evidence
               for f in secure_findings)


def test_bad_samesite_is_review_and_none_without_secure_fails(tmp_path):
    bad = run(tmp_path, ["a=one; SameSite=Banana"])
    assert next(f for f in bad.findings if f.check_id == "CK-03").status == "REVIEW"
    none = run(tmp_path, ["b=two; SameSite=None"])
    assert next(f for f in none.findings if f.check_id == "CK-03").status == "FAIL"


def test_unreadable_cookie_creates_gen03_and_skips_checks(tmp_path):
    result = run(tmp_path, ["novalue"])
    assert any(f.check_id == "GEN-03" for f in result.findings)
    assert all(any(s.check_id == check and s.reason == "check_failed" for s in result.skipped)
               for check in ("CK-01", "CK-02", "CK-03"))
