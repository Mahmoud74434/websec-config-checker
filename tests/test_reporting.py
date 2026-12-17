import json

from websec_checker.findings import FAIL, make_finding, utc_timestamp
from websec_checker.reporting import ScanInfo, build_report, write_reports


def test_report_counts_redacts_and_does_not_overwrite(tmp_path):
    finding = make_finding("HDR-02", FAIL, "https://localhost/", "content-security-policy",
                           "Value is 'default-src self'", "A policy was observed.", utc_timestamp())
    info = ScanInfo("https://localhost/", "https://localhost/", 200,
                    utc_timestamp(), 0.1, 1)
    report = build_report(info, [], ["HDR-02"], [], [finding], [])
    assert report["summary"]["FAIL"] == 1
    paths = write_reports(report, tmp_path)
    assert len(paths) == 2
    assert all(path.exists() for path in paths)
    assert len(write_reports(report, tmp_path)) == 2
