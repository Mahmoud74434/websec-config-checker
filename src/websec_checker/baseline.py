"""Save scan reports as baselines and compare a new scan with one.

A baseline is a saved JSON scan report (DATA-15). Comparing a new scan
with it shows which open issues are new, resolved or unchanged, and
which could not be compared (FR-26). REVIEW and FAIL count as open
issues; PASS does not.

The safety rule of this module: a finding is never called resolved
when its check was skipped in the current scan for that subject, for
any reason. Such a finding is listed as not compared.

This module reads and writes local files only. It sends nothing over
the network and does not decide exit codes; cli.py does that.

SRS references: FR-25, FR-26, FR-27, FR-28, ERR-11, DATA-15, DATA-16,
Section 6.3, Section 6.5.
"""

import json
from datetime import datetime
from pathlib import Path

from .findings import FAIL, REVIEW, finding_from_dict, make_skipped
from .reporting import (
    DISCLAIMER,
    TOOL_NAME,
    TOOL_VERSION,
    ReportError,
    report_stem,
    sanitize_text,
)

# The top-level keys every scan report has (DATA-13).
REPORT_KEYS = ("tool", "scan", "disclaimer", "summary", "enabled_checks",
               "evaluated_checks", "skipped_checks", "errors", "findings")

# The four groups of a comparison (FR-26, DATA-16).
NEW = "new"
RESOLVED = "resolved"
UNCHANGED = "unchanged"
NOT_COMPARED = "not_compared"
GROUPS = (NEW, RESOLVED, UNCHANGED, NOT_COMPARED)

OPEN_STATUSES = (REVIEW, FAIL)

# Cookie checks whose subject is hidden when a Set-Cookie header could
# not be read: they are then skipped for "set-cookie#N" instead.
COOKIE_CHECKS = ("CK-01", "CK-02", "CK-03")


class BaselineError(Exception):
    """A baseline problem (ERR-11). The message says what to do."""


class ComparisonNotPossible(BaselineError):
    """The current scan had no usable response, so no comparison is made.

    This is not ERR-11: the scan itself ends with exit code 3 (FR-27).
    """


# ---------------------------------------------------------------------
# Checks done before any network activity (FR-25, FR-28)
# ---------------------------------------------------------------------

def check_save_path(save_path, compare_path=None):
    """Refuse --save-baseline when its file exists (FR-25, ERR-11).

    Also refuses the same file for --save-baseline and
    --compare-baseline, because FR-25 needs two different files.
    """
    save = Path(save_path)
    if save.exists():
        raise BaselineError(
            f"The baseline file '{save_path}' already exists. Choose a new "
            "file name; existing baselines are never overwritten.")
    if compare_path is not None and _same_file(save, Path(compare_path)):
        raise BaselineError(
            "--save-baseline and --compare-baseline must name two "
            "different files.")


def prepare_comparison(baseline_path, target, enabled_checks):
    """Load the baseline and check it fits this scan (FR-28, ERR-11).

    target: ValidatedTarget.normalized_url of the current scan.
    enabled_checks: config.enabled_checks() of the current scan.
    Returns the baseline report dict, or raises BaselineError.
    """
    baseline = load_baseline(baseline_path)
    if baseline["scan"]["target"] != target:
        raise BaselineError(
            f"The baseline was made for {baseline['scan']['target']}, not "
            f"{target}. Compare scans of the same target only.")
    if set(baseline["enabled_checks"]) != set(enabled_checks):
        raise BaselineError(
            "The baseline was made with different enabled checks. Use the "
            "same configuration as the baseline scan, or save a new "
            "baseline.")
    return baseline


def load_baseline(path):
    """Read and validate a baseline file; return the report dict.

    Raises BaselineError when the file is missing, is not valid JSON,
    is not a scan report of this tool, or comes from a scan with no
    usable response.
    """
    data = _read_json(path)
    try:
        _validate_report(data)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise BaselineError(
            f"The baseline file '{path}' is not a valid scan report "
            f"({_short(error)}).") from None
    if not has_usable_response(data):
        raise BaselineError(
            f"The baseline file '{path}' comes from a scan with no usable "
            "response, so it cannot be used for comparison.")
    return data


def has_usable_response(report):
    """True when the report's scan received a usable response.

    reporting.py stores final_url and status_code as null when there
    was no usable response (exit code 3).
    """
    scan = report["scan"]
    return scan.get("final_url") is not None \
        and scan.get("status_code") is not None


# ---------------------------------------------------------------------
# Saving a baseline (FR-25)
# ---------------------------------------------------------------------

def save_baseline(report, path):
    """Save a scan report built by reporting.build_report() as a baseline.

    Refuses a scan with no usable response and an existing file.
    Raises BaselineError for those, or ReportError if writing fails.
    """
    if not has_usable_response(report):
        raise BaselineError(
            "The scan had no usable response, so it was not saved as a "
            "baseline.")
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "x", encoding="utf-8") as file:
            json.dump(report, file, indent=2, ensure_ascii=False)
            file.write("\n")
    except FileExistsError:
        raise BaselineError(
            f"The baseline file '{path}' already exists and was not "
            "overwritten.") from None
    except OSError:
        raise ReportError(
            f"The baseline file '{path}' could not be written. Check the "
            "folder and try another file name.") from None
    return target


# ---------------------------------------------------------------------
# Comparing two scans (FR-26, FR-27, DATA-16)
# ---------------------------------------------------------------------

def compare(baseline, current):
    """Compare the current scan report with a baseline report.

    Both are report dicts (Section 6.3). Returns the comparison report
    of Section 6.5. Raises ComparisonNotPossible when the current scan
    had no usable response (FR-27), and BaselineError when the two
    reports are for different targets or enabled checks.
    """
    if not has_usable_response(current):
        raise ComparisonNotPossible(
            "The current scan had no usable response, so no comparison "
            "with the baseline was made.")
    _require_same_setup(baseline, current)

    old = {f["finding_id"]: f for f in baseline["findings"]}
    new = {f["finding_id"]: f for f in current["findings"]}
    groups = {name: [] for name in GROUPS}
    for finding_id, finding in old.items():
        if finding["status"] in OPEN_STATUSES:
            name, entry = _classify_open(finding, new.get(finding_id),
                                         current)
            groups[name].append(entry)
    for finding_id, finding in new.items():
        before = old.get(finding_id)
        if finding["status"] in OPEN_STATUSES and not _is_open(before):
            groups[NEW].append(_entry(finding, before, finding))
    return _comparison_report(baseline, current, groups)


def _classify_open(old, now, current):
    """Put one finding that was open in the baseline into a group.

    A current skip takes precedence over any matching result: a check
    that was skipped for this subject cannot prove that it was fixed.
    Returns (group name, entry).
    """
    reason = skip_reason_for(current, old["check_id"], old["subject"])
    if reason is not None:
        entry = _entry(now or old, old, now)
        entry["current_skip_reason"] = reason
        return NOT_COMPARED, entry

    if now is not None:
        if now["status"] in OPEN_STATUSES:
            return UNCHANGED, _entry(now, old, now)
        return RESOLVED, _entry(now, old, now)  # now PASS

    if old["check_id"] not in current["evaluated_checks"]:
        entry = _entry(old, old, None)
        entry["current_skip_reason"] = None
        return NOT_COMPARED, entry
    return RESOLVED, _entry(old, old, None)  # no longer present


def skip_reason_for(report, check_id, subject):
    """Return why check_id was skipped for subject in report, or None.

    A skipped entry counts when it names this subject, or the whole
    check (subject null). For a cookie check, a skip for an unreadable
    Set-Cookie header ("set-cookie#N") counts too, because that header
    may be the same cookie in a form that could not be read.
    """
    for entry in report["skipped_checks"]:
        if entry["check_id"] != check_id:
            continue
        if entry["subject"] in (None, subject):
            return entry["reason"]
        if check_id in COOKIE_CHECKS and str(
                entry["subject"]).startswith("set-cookie#"):
            return entry["reason"]
    return None


def _is_open(finding):
    """True when a finding dict exists and is REVIEW or FAIL."""
    return finding is not None and finding["status"] in OPEN_STATUSES


def _entry(finding, before, now):
    """Build one comparison entry: the finding plus both statuses.

    finding: the finding dict to show (the current one when present).
    before: the baseline finding dict, or None.
    now: the current finding dict, or None when no longer present.
    """
    entry = dict(finding)
    entry["evidence"] = sanitize_text(str(entry.get("evidence", "")))
    entry["baseline_status"] = before["status"] if before else None
    entry["current_status"] = now["status"] if now else None
    return entry


def _comparison_report(baseline, current, groups):
    """Arrange the groups into the comparison report of DATA-16."""
    for name in GROUPS:
        groups[name].sort(key=lambda entry: entry["finding_id"])
    report = {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "disclaimer": DISCLAIMER,
        "baseline": _scan_summary(baseline),
        "current": _scan_summary(current),
        "counts": {name: len(groups[name]) for name in GROUPS},
    }
    report.update(groups)
    return report


def _scan_summary(report):
    """Return the target and timestamp of one scan report."""
    return {"target": report["scan"]["target"],
            "started_at": report["scan"]["started_at"]}


def _require_same_setup(baseline, current):
    """Refuse to compare scans of different targets or enabled checks."""
    if baseline["scan"]["target"] != current["scan"]["target"]:
        raise BaselineError("The baseline and the current scan are for "
                            "different targets.")
    if set(baseline["enabled_checks"]) != set(current["enabled_checks"]):
        raise BaselineError("The baseline and the current scan used "
                            "different enabled checks.")


def write_comparison(comparison, output_dir):
    """Write the comparison report as indented UTF-8 JSON.

    The name follows the scan reports, for example
    compare_localhost-3000_20261216T153500Z.json, with "_2", "_3" ...
    added if needed, so no file is overwritten. Returns the path, or
    raises ReportError.
    """
    folder = Path(output_dir)
    stem = "compare_" + report_stem(comparison["current"])[len("scan_"):]
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for number in range(1, 1000):
            name = stem if number == 1 else f"{stem}_{number}"
            path = folder / f"{name}.json"
            if path.exists():
                continue
            with open(path, "x", encoding="utf-8") as file:
                json.dump(comparison, file, indent=2, ensure_ascii=False)
                file.write("\n")
            return path
    except OSError:
        pass
    raise ReportError(
        f"The comparison report could not be written to '{output_dir}'. "
        "Check the folder, or choose another with --output-dir.")


def comparison_counts_text(comparison):
    """Return the one-line counts for the console (FR-27)."""
    counts = comparison["counts"]
    return (f"Compared with baseline: {counts[NEW]} new, "
            f"{counts[RESOLVED]} resolved, {counts[UNCHANGED]} unchanged, "
            f"{counts[NOT_COMPARED]} not compared.")


# ---------------------------------------------------------------------
# Reading and validating a report file
# ---------------------------------------------------------------------

def _read_json(path):
    """Read a JSON file, refusing duplicate keys. Raises BaselineError."""
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file, object_pairs_hook=_no_duplicate_keys)
    except FileNotFoundError:
        raise BaselineError(
            f"The baseline file '{path}' does not exist. Check the path, "
            "or save a baseline first with --save-baseline.") from None
    except (OSError, UnicodeDecodeError):
        raise BaselineError(
            f"The baseline file '{path}' could not be read.") from None
    except ValueError as error:
        raise BaselineError(
            f"The baseline file '{path}' is not valid JSON "
            f"({_short(error)}).") from None


def _no_duplicate_keys(pairs):
    """Build a dict, refusing a key that appears twice."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key '{key}'")
        result[key] = value
    return result


def _validate_report(data):
    """Check the structure of a scan report (DATA-13, DATA-15).

    Raises KeyError, TypeError or ValueError with a short reason.
    """
    if not isinstance(data, dict):
        raise TypeError("the file does not hold a JSON object")
    missing = [key for key in REPORT_KEYS if key not in data]
    if missing:
        raise ValueError(f"missing key(s): {', '.join(missing)}")
    if data["tool"].get("name") != TOOL_NAME:
        raise ValueError("it was not written by this tool")
    _validate_scan(data["scan"])
    for key in ("enabled_checks", "evaluated_checks"):
        if not all(isinstance(item, str) for item in _as_list(data, key)):
            raise TypeError(f"'{key}' must be a list of check IDs")
    for entry in _as_list(data, "skipped_checks"):
        make_skipped(entry["check_id"], entry["reason"], entry["subject"])
    for entry in _as_list(data, "findings"):
        finding = finding_from_dict(entry)
        if finding.target != data["scan"]["target"]:
            raise ValueError(f"finding '{finding.finding_id}' is for "
                             "another target")


def _validate_scan(scan):
    """Check the "scan" part of a report."""
    if not isinstance(scan, dict) or not isinstance(scan.get("target"), str):
        raise TypeError("'scan' must hold the target URL")
    datetime.strptime(scan["started_at"], "%Y-%m-%dT%H:%M:%SZ")
    status = scan.get("status_code")
    if status is not None and (isinstance(status, bool)
                               or not isinstance(status, int)):
        raise TypeError("'status_code' must be a whole number or null")


def _as_list(data, key):
    """Return data[key], which must be a list."""
    if not isinstance(data[key], list):
        raise TypeError(f"'{key}' must be a list")
    return data[key]


def _same_file(first, second):
    """True when two paths name the same file."""
    try:
        return first.resolve() == second.resolve()
    except OSError:
        return False


def _short(error):
    """Return an error's text, cut to keep messages short."""
    text = str(error).rstrip(".")
    return text if len(text) <= 120 else text[:117] + "..."
