"""Command-line entry point: read options, run one scan, write reports.

This module only connects the other modules in the order of SRS
Section 7.1. It does not check headers, cookies or certificates itself.

1. Before any network activity: configuration (ERR-03), URL and host
   authorization (ERR-01, ERR-02), baseline files (ERR-11) and the
   output folder (ERR-10).
2. The GET requests (http_client.fetch), which also do the name lookup
   (ERR-04, ERR-13) and report request errors (ERR-05 to ERR-08).
3. Header, cookie and TLS checks on the last response, and the
   separate TLS connection when Section 3.4.1 needs it.
4. Writing the reports, the baseline and the comparison.

Exit codes follow SRS Section 7.3. Expected problems print a short
message, never a Python traceback (NFR-09).

SRS references: FR-01, FR-02, FR-05, FR-24, FR-25, FR-27, SAFE-05,
Section 3.4.1, Section 7.
"""

import argparse
import sys
import time
from dataclasses import dataclass, field

from . import baseline
from . import reporting
from .checks.cookies import run_cookie_checks
from .checks.headers import run_header_checks
from .checks.tls import run_tls_checks
from .config import ConfigError, load_config
from .findings import FAIL, PASS, REVIEW, utc_timestamp
from .http_client import fetch
from .tls_inspector import inspect_tls
from .validation import TargetError, validate_target_url

# Exit codes (SRS Section 7.3).
EXIT_OK = 0
EXIT_INTERNAL_ERROR = 1
EXIT_REFUSED = 2
EXIT_NO_RESPONSE = 3
EXIT_WRITE_FAILED = 4

REMINDER = (
    "Reminder: scan only systems you own or are explicitly authorized "
    "to test. Findings are configuration observations, not proof of "
    "vulnerabilities."
)

EXAMPLES = """examples:
  python -m websec_checker http://localhost:3000
  python -m websec_checker https://localhost:8443 --lab-allow-self-signed
  python -m websec_checker http://localhost:3000 --save-baseline \
reports/baseline_weak.json
  python -m websec_checker http://localhost:3000 --compare-baseline \
reports/baseline_weak.json
"""


class _Parser(argparse.ArgumentParser):
    """An argument parser that shows the full help on a usage mistake.

    FR-05: missing arguments print the usage message with examples.
    """

    def error(self, message):
        self.print_help(sys.stderr)
        self.exit(EXIT_REFUSED, f"\nerror: {message}\n")


@dataclass
class ScanPlan:
    """Everything checked before the scan starts."""

    config: object  # config.Config
    target: object  # validation.ValidatedTarget
    output_dir: str
    baseline_report: dict | None  # loaded --compare-baseline, or None


@dataclass
class ScanResults:
    """Everything the check modules produced for one scan."""

    fetch_result: object  # http_client.FetchResult
    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    evaluated: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def add(self, check_results):
        """Add the findings, skips and evaluated IDs of one check module."""
        self.findings.extend(check_results.findings)
        self.skipped.extend(check_results.skipped)
        self.evaluated.extend(check_results.evaluated)


def build_parser():
    """Return the parser for the options of FR-02."""
    parser = _Parser(
        prog="python -m websec_checker",
        description="Check the security configuration of one authorized "
                    "web application URL with ordinary GET requests.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="the URL to scan, for example "
                        "http://localhost:3000")
    parser.add_argument("--config", metavar="FILE",
                        help="configuration file (default: config.json)")
    parser.add_argument("--output-dir", metavar="FOLDER",
                        help="folder for reports (default: reports)")
    parser.add_argument("--save-baseline", metavar="FILE",
                        help="save this scan as a new baseline file")
    parser.add_argument("--compare-baseline", metavar="FILE",
                        help="compare this scan with a saved baseline")
    parser.add_argument("--lab-allow-self-signed", action="store_true",
                        help="continue past an untrusted certificate on an "
                             "authorized lab target, for this run only")
    return parser


def main(argv=None):
    """Run the tool and return its exit code.

    No traceback is shown for expected problems. Anything unexpected
    gives a short message and exit code 1 (ERR-12).
    """
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        _error("The scan was cancelled.")
        return EXIT_INTERNAL_ERROR
    except Exception as error:  # ERR-12: never show a traceback
        _error(f"An unexpected internal error occurred "
               f"({error.__class__.__name__}). Please report it with the "
               "command you ran.")
        return EXIT_INTERNAL_ERROR


def run(args):
    """Do the pre-scan checks, the scan and the outputs; return exit code."""
    print(REMINDER)
    try:
        plan = prepare(args)
    except (ConfigError, TargetError, baseline.BaselineError) as error:
        _error(str(error))
        return EXIT_REFUSED
    except reporting.ReportError as error:
        _error(str(error))
        return EXIT_WRITE_FAILED

    started_at = utc_timestamp()
    clock = time.monotonic()
    results = scan(plan, args.lab_allow_self_signed, started_at)
    error = results.fetch_result.error
    if error is not None and error.exit_code == EXIT_REFUSED:
        _error(error.message)  # ERR-13: no report is written
        return EXIT_REFUSED

    info = reporting.scan_info_from_fetch(
        plan.target.normalized_url, results.fetch_result, started_at,
        time.monotonic() - clock, args.lab_allow_self_signed)
    report = reporting.build_report(
        info, plan.config.enabled_checks(), results.evaluated,
        results.skipped, results.findings, results.errors)
    return finish(args, plan, results, report)


def prepare(args):
    """Run every check that needs no network, in the order of Section 7.1.

    Raises ConfigError, TargetError or BaselineError (exit code 2), or
    ReportError for an output folder that cannot be written (exit 4).
    """
    config = load_config(args.config)
    for notice in config.notices:
        print(f"Notice: {notice}")
    target = validate_target_url(args.target, config)

    if args.save_baseline:
        baseline.check_save_path(args.save_baseline, args.compare_baseline)
    baseline_report = None
    if args.compare_baseline:
        baseline_report = baseline.prepare_comparison(
            args.compare_baseline, target.normalized_url,
            config.enabled_checks())

    output_dir = args.output_dir or config.output_dir
    reporting.ensure_output_dir(output_dir)
    return ScanPlan(config, target, output_dir, baseline_report)


def scan(plan, lab_allow_self_signed, started_at):
    """Send the GET requests and run every check; return ScanResults."""
    fetch_result = fetch(plan.target, plan.config, lab_allow_self_signed)
    results = ScanResults(fetch_result)
    if fetch_result.ok:
        _check_response(plan, results, started_at)
    elif fetch_result.error.exit_code != EXIT_REFUSED:
        _check_no_response(plan, results, started_at)
    return results


def _check_response(plan, results, started_at):
    """Run the checks on a usable response (Section 3.4.1, steps 2 and 3)."""
    record = results.fetch_result.response
    config = plan.config
    target = plan.target.normalized_url
    results.add(run_header_checks(record, config, target, started_at))
    results.add(run_cookie_checks(record, config, target, started_at))

    tls_record = None
    if record.scheme == "https" and config.is_enabled("TLS-03"):
        tls_record = inspect_tls(record.host, record.port,
                                 config.timeout_seconds)
        if tls_record.connection_failed:  # step 3
            results.errors.append(reporting.error_from_tls(tls_record))
    results.add(run_tls_checks(tls_record, config, target, record.scheme,
                               started_at, True, record.lab_option_used))


def _check_no_response(plan, results, started_at):
    """Fill in the results of a scan without a usable response.

    Section 3.4.1 step 1: when a GET failed certificate verification,
    the separate connection gives TLS-03 FAIL with its reason. Every
    other check is skipped with no_response (Section 6.3).
    """
    error = results.fetch_result.error
    config = plan.config
    results.errors.append(reporting.error_from_fetch(error))

    tls_record = None
    if (error.kind == "tls_verification_failed"
            and config.is_enabled("TLS-03")):
        tls_record = inspect_tls(error.host, error.port,
                                 config.timeout_seconds)
        if tls_record.connection_failed:
            results.errors.append(reporting.error_from_tls(tls_record))
    results.add(run_tls_checks(tls_record, config, plan.target.normalized_url,
                               None, started_at, False, False))
    results.skipped.extend(reporting.skips_for_no_response(
        config, results.findings, results.skipped))


def finish(args, plan, results, report):
    """Write the reports, baseline and comparison; print the summary."""
    usable = results.fetch_result.ok
    exit_code = EXIT_OK if usable else EXIT_NO_RESPONSE
    _print_notes(args, results, report)
    written = []
    try:
        written += reporting.write_reports(report, plan.output_dir)
        written += _baseline_outputs(args, plan, report, usable)
    except (reporting.ReportError, baseline.BaselineError) as error:
        _error(str(error))
        exit_code = EXIT_WRITE_FAILED
    print_summary(report, written)
    return exit_code


def _baseline_outputs(args, plan, report, usable):
    """Save the baseline and write the comparison when they were asked for.

    A scan without a usable response is never saved as a baseline
    (FR-25) and is never compared (FR-27).
    """
    written = []
    if args.save_baseline:
        if usable:
            written.append(baseline.save_baseline(report,
                                                  args.save_baseline))
        else:
            print("Notice: the scan had no usable response, so it was not "
                  "saved as a baseline.")
    if plan.baseline_report is not None:
        if usable:
            comparison = baseline.compare(plan.baseline_report, report)
            written.append(baseline.write_comparison(comparison,
                                                     plan.output_dir))
            print(baseline.comparison_counts_text(comparison))
        else:
            print("Notice: the scan had no usable response, so no "
                  "comparison with the baseline was made.")
    return written


def _print_notes(args, results, report):
    """Print the scan's errors and notices in plain words."""
    for entry in report["errors"]:
        label = entry["error_id"] or "Note"
        _error(f"{label}: {entry['message']}")
    if results.fetch_result.ok:
        for note in results.fetch_result.response.notes:
            print(f"Notice: {reporting.sanitize_text(note)}")
    if args.lab_allow_self_signed and not report["scan"]["lab_option_used"]:
        print("Notice: --lab-allow-self-signed had no effect, because no "
              "https URL was requested.")


def print_summary(report, written):
    """Print the short summary of FR-24."""
    summary = report["summary"]
    scan_info = report["scan"]
    print()
    print("Scan summary")
    print(f"  Target:        {scan_info['target']}")
    print(f"  Final URL:     {scan_info['final_url'] or 'no usable response'}")
    print(f"  GET requests:  {scan_info['requests_sent']}")
    print(f"  Results:       {summary[PASS]} PASS, {summary[REVIEW]} REVIEW, "
          f"{summary[FAIL]} FAIL")
    print(f"  Skipped:       {summary['skipped']} skipped check(s)")
    if written:
        print("  Files written:")
        for path in written:
            print(f"    {path}")
    else:
        print("  Files written: none")
    print(reporting.DISCLAIMER)


def _error(message):
    """Print a message for the user on the error stream."""
    print(message, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
