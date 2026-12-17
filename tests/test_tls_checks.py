import json

from websec_checker.config import load_config
from websec_checker.tls_inspector import (
    OUTCOME_CONNECTION_FAILED,
    OUTCOME_VERIFIED,
    OUTCOME_VERIFY_FAILED,
    TlsRecord,
)
from websec_checker.checks.tls import run_tls_checks


def make_config(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({}), encoding="utf-8")
    return load_config(path)


def run(config, tls, scheme="https", usable=True, lab=False):
    return run_tls_checks(
        tls_record=tls,
        config=config,
        target="https://localhost/",
        final_scheme=scheme if usable else None,
        scan_timestamp="2026-01-01T00:00:00Z",
        usable_response=usable,
        lab_option_used=lab,
    )


def test_verified_https_certificate_passes_tls03(tmp_path):
    config = make_config(tmp_path)
    tls = TlsRecord(
        host="localhost", port=443, outcome=OUTCOME_VERIFIED,
        message="verified", protocol="TLSv1.3", subject="CN=localhost",
        issuer="CN=Lab CA", host_names=["localhost"],
    )

    result = run(config, tls)

    assert [(f.check_id, f.status) for f in result.findings] == [
        ("TLS-01", "PASS"), ("TLS-03", "PASS")
    ]


def test_http_reviews_tls01_and_skips_tls03(tmp_path):
    config = make_config(tmp_path)

    result = run(config, None, scheme="http")

    assert any(f.check_id == "TLS-01" and f.status == "REVIEW"
               for f in result.findings)
    assert any(s.check_id == "TLS-03" and s.reason == "not_applicable_http"
               for s in result.skipped)


def test_unverified_certificate_fails_without_lab_option(tmp_path):
    config = make_config(tmp_path)
    tls = TlsRecord(
        host="localhost", port=443, outcome=OUTCOME_VERIFY_FAILED,
        message="certificate rejected", verify_reason="self_signed",
    )

    result = run(config, tls)

    finding = next(f for f in result.findings if f.check_id == "TLS-03")
    assert finding.status == "FAIL"


def test_unverified_certificate_is_review_with_lab_option(tmp_path):
    config = make_config(tmp_path)
    tls = TlsRecord(
        host="localhost", port=443, outcome=OUTCOME_VERIFY_FAILED,
        message="certificate rejected", verify_reason="self_signed",
    )

    result = run(config, tls, lab=True)

    finding = next(f for f in result.findings if f.check_id == "TLS-03")
    assert finding.status == "REVIEW"


def test_non_certificate_tls_failure_skips_tls03(tmp_path):
    config = make_config(tmp_path)
    tls = TlsRecord(
        host="localhost", port=443, outcome=OUTCOME_CONNECTION_FAILED,
        message="TLS handshake failed", error_kind="tls_error",
    )

    result = run(config, tls)

    assert not any(f.check_id == "TLS-03" for f in result.findings)
    assert any(s.check_id == "TLS-03" and s.reason == "check_failed"
               for s in result.skipped)


def test_no_response_with_verified_tls_skips_tls03(tmp_path):
    config = make_config(tmp_path)
    tls = TlsRecord(
        host="localhost", port=443, outcome=OUTCOME_VERIFIED,
        message="verified",
    )

    result = run(config, tls, usable=False)

    assert not any(f.check_id == "TLS-03" for f in result.findings)
    assert any(s.check_id == "TLS-03" and s.reason == "no_response"
               for s in result.skipped)
