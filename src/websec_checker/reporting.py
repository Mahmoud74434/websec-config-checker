"""Build and write the JSON and CSV scan reports.

This module turns the results of one scan into the JSON report of SRS
Section 6.3 and the CSV report of Section 6.4, and writes them as files.
It also redacts and shortens values before anything is written:

- no raw Set-Cookie value, cookie value or response body is ever passed
  to this module or written by it (SAFE-12, DATA-18);
- sensitive header values are replaced with [REDACTED] (SAFE-13);
- evidence is cut to at most 300 characters (SAFE-13);
- an existing file is never overwritten (FR-23).

It sends nothing over the network. Baseline comparison (baseline.py)
and console output (cli.py) are not done here.

SRS references: FR-21, FR-22, FR-23, NFR-07, NFR-10, SAFE-10, SAFE-12,
SAFE-13, SAFE-15, SAFE-19, DATA-13, DATA-14, DATA-18, Section 6.3.
"""

import csv
import json
import re
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from .config import ALWAYS_ON_CHECKS, CORE_CHECKS, OPTIONAL_CHECKS
from .config import SEVERITIES
from .findings import (
    FINDING_FIELDS,
    SKIP_DISABLED,
    SKIP_NO_RESPONSE,
    STATUSES,
    make_skipped,
)

TOOL_NAME = "websec-config-checker"
TOOL_VERSION = "1.0.0"

# The fixed disclaimer of every report (SAFE-10, SAFE-19).
DISCLAIMER = (
    "Findings are configuration observations, not proof of exploitable "
    "vulnerabilities. A scan without FAIL results does not mean the "
    "application is secure. An allowlist entry does not prove ownership "
    "of, or permission to test, a host."
)

# Every check in SRS order, used to sort check lists in the report.
CHECK_ORDER = ALWAYS_ON_CHECKS + CORE_CHECKS + OPTIONAL_CHECKS

MAX_EVIDENCE = 300  # characters (SAFE-13)
REDACTED = "[REDACTED]"

# Headers whose values are always hidden (SAFE-13).
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie",
                     "set-cookie"}
SENSITIVE_WORDS = ("token", "key", "secret", "session")

# "Authorization: Bearer abc" -> hide everything after the colon.
SENSITIVE_HEADER_LINE = re.compile(
    r"(?i)\b((?:proxy-)?authorization|set-cookie|cookie)(\s*:\s*)"
    r"([^'\"\r\n]+)")
# "api_key=abc" or "session: abc" -> hide the value up to a separator.
SENSITIVE_PAIR = re.compile(
    r"(?i)\b([a-z0-9_-]*(?:token|key|secret|session)[a-z0-9_-]*)"
    r"(\s*[:=]\s*)([^\s;,&'\"]+)")

# A spreadsheet may run a cell that starts with one of these as a formula.
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")

FORMATS = ("json", "csv")


class ReportError(Exception):
    """Raised when a report cannot be written (ERR-10, exit code 4)."""


@dataclass
class ScanInfo:
    """The "scan" part of the JSON report (Section 6.3).

    final_url and status_code are None when there was no usable
    response. Header values are deliberately not part of this record.
    """

    target: str  # normalized URL the user gave
    final_url: str | None
    status_code: int | None
    started_at: str  # from findings.utc_timestamp()
    duration_seconds: float
    requests_sent: int  # GET requests, retries included (NFR-07)
    resolved_addresses: list = field(default_factory=list)
    lab_option_used: bool = False

    def to_dict(self):
        """Return the record with the keys of Section 6.3."""
        return asdict(self)


def scan_info_from_fetch(target, fetch_result, started_at, duration_seconds,
                         lab_option_given=False):
    """Build a ScanInfo from http_client.fetch()'s result.

    target: ValidatedTarget.normalized_url.
    fetch_result: the FetchResult. Only counters, addresses, the final
    URL and the status code are copied; headers are never read here.
    lab_option_given: True if --lab-allow-self-signed was passed; used
    only when there was no usable response.
    """
    record = fetch_result.response
    if record is not None:
        return ScanInfo(target, record.url, record.status_code, started_at,
                        round(duration_seconds, 2), record.requests_sent,
                        list(record.resolved_addresses),
                        record.lab_option_used)
    error = fetch_result.error
    used = bool(lab_option_given and error.url.startswith("https://"))
    return ScanInfo(target, None, None, started_at,
                    round(duration_seconds, 2), error.requests_sent,
                    list(error.resolved_addresses), used)


def error_entry(error_id, kind, message):
    """Return one entry for the report's "errors" list.

    error_id is an ERR-xx value, or None when the SRS gives none (for
    example a failed separate TLS connection, Section 3.4.1 step 3).
    """
    return {"error_id": error_id, "kind": kind,
            "message": sanitize_text(message)}


def error_from_fetch(fetch_error):
    """Return the "errors" entry for an http_client.FetchError."""
    return error_entry(fetch_error.error_id, fetch_error.kind,
                       fetch_error.message)


def error_from_tls(tls_record):
    """Return the "errors" entry for a failed separate TLS connection."""
    return error_entry(None, f"tls_inspection_{tls_record.error_kind}",
                       tls_record.message)


def skips_for_no_response(config, findings, skipped):
    """Return the skipped entries a scan without a response still needs.

    Section 6.3: GEN-01 to GEN-03, CK-00 and every enabled check without
    a finding are skipped with no_response; disabled checks keep the
    higher-priority reason "disabled" (FR-17). Checks that already have
    a finding or a skipped entry are left alone.
    """
    covered = {f.check_id for f in findings}
    covered |= {s.check_id for s in skipped}
    extra = []
    for check_id in CHECK_ORDER:
        if check_id in covered:
            continue
        reason = (SKIP_NO_RESPONSE if config.is_enabled(check_id)
                  else SKIP_DISABLED)
        extra.append(make_skipped(check_id, reason))
    return extra


def build_report(scan_info, enabled_checks, evaluated_checks, skipped_checks,
                 findings, errors):
    """Build the JSON report as a dict with the keys of DATA-13.

    scan_info: a ScanInfo.
    enabled_checks: config.enabled_checks().
    evaluated_checks: check IDs from all check modules (duplicates are
    removed here, for example GEN-03 from headers and cookies).
    skipped_checks: SkippedCheck objects.
    findings: Finding objects.
    errors: entries from error_entry(), error_from_fetch() or
    error_from_tls().
    """
    finding_dicts = [_safe_finding(f.to_dict()) for f in findings]
    skipped_dicts = _unique([s.to_dict() for s in skipped_checks])
    return {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "scan": scan_info.to_dict(),
        "disclaimer": DISCLAIMER,
        "summary": _summary(finding_dicts, skipped_dicts),
        "enabled_checks": _in_check_order(enabled_checks),
        "evaluated_checks": _in_check_order(evaluated_checks),
        "skipped_checks": skipped_dicts,
        "errors": [_safe_error(e) for e in errors],
        "findings": finding_dicts,
    }


def _summary(finding_dicts, skipped_dicts):
    """Count findings by status and severity, and count skipped entries."""
    summary = {status: 0 for status in STATUSES}
    summary["skipped"] = len(skipped_dicts)
    by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in finding_dicts:
        summary[finding["status"]] += 1
        by_severity[finding["severity"]] += 1
    summary["by_severity"] = by_severity
    return summary


def _in_check_order(check_ids):
    """Remove duplicates and sort check IDs in SRS order."""
    unique = list(dict.fromkeys(check_ids))

    def position(check_id):
        if check_id in CHECK_ORDER:
            return CHECK_ORDER.index(check_id)
        return len(CHECK_ORDER)

    return sorted(unique, key=position)


def _unique(entries):
    """Remove exact duplicate dicts, keeping the first of each."""
    seen = []
    for entry in entries:
        if entry not in seen:
            seen.append(entry)
    return seen


def _safe_finding(finding):
    """Redact and shorten a finding's evidence before it is written."""
    evidence = finding["evidence"]
    if (finding["check_id"].startswith("HDR-")
            and is_sensitive_header(finding["subject"])):
        evidence = REDACTED
    finding["evidence"] = sanitize_text(evidence)
    return finding


def _safe_error(entry):
    """Copy an errors entry, with its message redacted and shortened."""
    entry = dict(entry)
    entry["message"] = sanitize_text(str(entry.get("message", "")))
    return entry


def is_sensitive_header(name):
    """Return True if a header's value must be hidden (SAFE-13)."""
    lowered = name.strip().lower()
    return (lowered in SENSITIVE_HEADERS
            or any(word in lowered for word in SENSITIVE_WORDS))


def redact_header_value(name, value):
    """Return a header value safe for a report: redacted or shortened."""
    if is_sensitive_header(name):
        return REDACTED
    return shorten(value)


def sanitize_text(text):
    """Hide sensitive "name: value" or "name=value" pairs, then shorten.

    This is a second safety net: the check modules already avoid putting
    secrets into evidence and messages.
    """
    text = SENSITIVE_HEADER_LINE.sub(rf"\1\2{REDACTED}", text)
    text = SENSITIVE_PAIR.sub(rf"\1\2{REDACTED}", text)
    return shorten(text)


def shorten(text, limit=MAX_EVIDENCE):
    """Cut text to at most limit characters, ending with "..." if cut."""
    if len(text) <= limit:
        return text
    return text[:limit - 3] + "..."


def ensure_output_dir(output_dir):
    """Create the output folder if needed and check it can be written.

    Call this before any network activity (ERR-10). Raises ReportError.
    """
    folder = Path(output_dir)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=folder):
            pass
    except OSError:
        raise ReportError(
            f"The output folder '{output_dir}' cannot be created or "
            "written. Choose another folder with --output-dir.") from None
    return folder


def write_reports(report, output_dir, formats=FORMATS):
    """Write the report as JSON and/or CSV and return the file paths.

    The file names hold the host, port and UTC start time, for example
    scan_localhost-3000_20261216T153500Z.json (FR-23). If that name is
    taken, "_2", "_3" and so on are added, so no file is overwritten.
    Raises ReportError when a file cannot be written.
    """
    unknown = [f for f in formats if f not in FORMATS]
    if unknown or not formats:
        raise ValueError(f"formats must be taken from {', '.join(FORMATS)}.")
    folder = Path(output_dir)
    stem = _free_stem(folder, report_stem(report["scan"]), formats)
    writers = {"json": _write_json, "csv": _write_csv}
    paths = []
    try:
        for name in formats:
            path = folder / f"{stem}.{name}"
            writers[name](report, path)
            paths.append(path)
    except OSError:
        raise ReportError(
            f"The report could not be written to '{output_dir}'. Check "
            "the folder, or choose another with --output-dir.") from None
    return paths


def report_stem(scan):
    """Return the file name without extension, from the scan dict.

    Example: "scan_localhost-3000_20261216T153500Z". Characters that are
    not safe in file names, such as ":" in an IPv6 address, become "_".
    """
    parts = urlsplit(scan["target"])
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = re.sub(r"[^a-z0-9.-]", "_", (parts.hostname or "unknown").lower())
    moment = datetime.strptime(scan["started_at"], "%Y-%m-%dT%H:%M:%SZ")
    return f"scan_{host}-{port}_{moment.strftime('%Y%m%dT%H%M%SZ')}"


def _free_stem(folder, stem, formats):
    """Return stem, or stem_2, stem_3, ..., with no existing file."""
    for number in range(1, 1000):
        candidate = stem if number == 1 else f"{stem}_{number}"
        if not any((folder / f"{candidate}.{f}").exists() for f in formats):
            return candidate
    raise ReportError(f"Too many reports named '{stem}' already exist.")


def _write_json(report, path):
    """Write indented UTF-8 JSON; mode "x" refuses an existing file."""
    with open(path, "x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)
        file.write("\n")


def _write_csv(report, path):
    """Write one header row and one quoted row per finding (DATA-14).

    "utf-8-sig" is UTF-8 with a marker that helps Excel read it.
    Skipped checks appear only in the JSON report.
    """
    with open(path, "x", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file, quoting=csv.QUOTE_ALL)
        writer.writerow(FINDING_FIELDS)
        for finding in report["findings"]:
            writer.writerow([_csv_cell(finding[name])
                             for name in FINDING_FIELDS])


def _csv_cell(value):
    """Stop a spreadsheet from treating a cell as a formula."""
    text = str(value)
    if text.startswith(FORMULA_START):
        return "'" + text
    return text
