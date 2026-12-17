"""Define findings, skipped checks and the details of every check.

A finding is the recorded result of one evaluated check on one subject
(SRS Section 6.1). A skipped check is a check that produced no status,
with one recorded reason (FR-17). This module only builds and checks
these records. It sends nothing over the network and runs no security
checks itself.

SRS references: Section 3.4 (names, severities, remediation), FR-17,
FR-18, FR-19, DATA-01 to DATA-11, DATA-13.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from .config import ALWAYS_ON_CHECKS, CONFIGURABLE_CHECKS, CORE_CHECKS
from .config import SEVERITIES

# The three statuses a finding can have (FR-17).
PASS = "PASS"
REVIEW = "REVIEW"
FAIL = "FAIL"
STATUSES = (PASS, REVIEW, FAIL)

# Skip reasons, highest priority first (FR-17). When more than one
# reason applies, the first one in this list is used.
SKIP_DISABLED = "disabled"
SKIP_NO_RESPONSE = "no_response"
SKIP_NOT_APPLICABLE_HTTP = "not_applicable_http"
SKIP_CHECK_FAILED = "check_failed"
SKIP_REASONS = (
    SKIP_DISABLED,
    SKIP_NO_RESPONSE,
    SKIP_NOT_APPLICABLE_HTTP,
    SKIP_CHECK_FAILED,
)

# Remediation text of every PASS finding (FR-18).
PASS_REMEDIATION = "No action needed."

# Fixed subjects (FR-19). GEN-01 and CK-00 are not named in FR-19, so
# this project uses "status" for the status code and "set-cookie" (the
# header name) for "no cookies observed".
SUBJECT_TLS = "tls"
SUBJECT_STATUS = "status"
SUBJECT_NO_COOKIES = "set-cookie"
SUBJECT_INVALID_LOCATION = "(invalid)"
SUBJECT_NO_PATH = "(none)"

# The 11 fields of Section 6.1, in the order used by the CSV report
# (DATA-14).
FINDING_FIELDS = (
    "finding_id",
    "check_id",
    "check_name",
    "status",
    "severity",
    "target",
    "subject",
    "evidence",
    "explanation",
    "remediation",
    "scan_timestamp",
)


@dataclass(frozen=True)
class CheckInfo:
    """The fixed details of one check, from SRS Section 3.4."""

    name: str
    default_severity: str
    remediation: str
    level: str  # "Core" or "Optional"


CHECKS = {
    "GEN-01": CheckInfo(
        "HTTP status code", "Info",
        "Scan the URL of a normal application page that returns 200, or "
        "confirm the error or redirect page is intended.", "Core"),
    "GEN-02": CheckInfo(
        "Redirect not followed", "Info",
        "Confirm the redirect target is correct. Add its host to the "
        "allowlist only if you are authorized to test it.", "Core"),
    "GEN-03": CheckInfo(
        "Value could not be parsed", "Info",
        "Inspect the raw header by hand (for example with curl -I) and "
        "correct its syntax.", "Core"),
    "CK-00": CheckInfo(
        "No cookies observed", "Info",
        "No action needed. Cookies set only on other pages or after login "
        "are not seen by this scan.", "Core"),
    "HDR-01": CheckInfo(
        "Strict-Transport-Security header", "Medium",
        "Add Strict-Transport-Security: max-age=31536000; "
        "includeSubDomains once the whole site works over HTTPS.", "Core"),
    "HDR-02": CheckInfo(
        "Content-Security-Policy header", "Medium",
        "Define a Content-Security-Policy header that lists allowed "
        "sources; remove unsafe-inline and unsafe-eval where possible.",
        "Core"),
    "HDR-03": CheckInfo(
        "X-Content-Type-Options header", "Low",
        "Add X-Content-Type-Options: nosniff.", "Core"),
    "HDR-04": CheckInfo(
        "Framing protection", "Medium",
        "Add Content-Security-Policy: frame-ancestors 'self' or "
        "X-Frame-Options: DENY.", "Core"),
    "CK-01": CheckInfo(
        "Cookie Secure attribute", "Medium",
        "Set the Secure attribute and serve the site over HTTPS.", "Core"),
    "CK-02": CheckInfo(
        "Cookie HttpOnly attribute", "Medium",
        "Set HttpOnly unless page scripts must read this cookie.", "Core"),
    "CK-03": CheckInfo(
        "Cookie SameSite attribute", "Low",
        "Set SameSite=Lax or Strict; if None is required, also set "
        "Secure.", "Core"),
    "TLS-01": CheckInfo(
        "HTTPS in use", "Medium",
        "Serve the application over HTTPS.", "Core"),
    "TLS-03": CheckInfo(
        "Certificate trusted and matches host name", "High",
        "Install a certificate from a trusted issuer that covers this host "
        "name and has not expired.", "Core"),
    "HDR-05": CheckInfo(
        "Referrer-Policy header", "Low",
        "Add Referrer-Policy: strict-origin-when-cross-origin or a "
        "stricter value.", "Optional"),
    "HDR-06": CheckInfo(
        "Permissions-Policy header", "Info",
        "Add a Permissions-Policy that disables browser features the "
        "application does not use.", "Optional"),
    "HDR-07": CheckInfo(
        "Version disclosure in Server or X-Powered-By", "Info",
        "Configure the server or framework to omit version numbers from "
        "Server and X-Powered-By.", "Optional"),
    "TLS-02": CheckInfo(
        "Negotiated TLS version", "High",
        "Disable TLS 1.0 and 1.1 in the server configuration.", "Optional"),
    "TLS-04": CheckInfo(
        "Certificate expiry warning", "Medium",
        "Renew the certificate before it expires.", "Optional"),
}

# Checks whose status never changes (Section 3.4).
FIXED_STATUS = {"GEN-02": REVIEW, "GEN-03": REVIEW, "CK-00": PASS}


@dataclass(frozen=True)
class Finding:
    """One finding with the 11 fields of SRS Section 6.1.

    Create findings with make_finding(), which fills in the ID, name,
    severity and remediation and checks every value.
    """

    finding_id: str
    check_id: str
    check_name: str
    status: str
    severity: str
    target: str
    subject: str
    evidence: str
    explanation: str
    remediation: str
    scan_timestamp: str

    @property
    def is_open(self):
        """True for REVIEW and FAIL, the "open issues" of FR-26."""
        return self.status in (REVIEW, FAIL)

    def to_dict(self):
        """Return the finding as a dict in the Section 6.1 field order."""
        return {name: getattr(self, name) for name in FINDING_FIELDS}


@dataclass(frozen=True)
class SkippedCheck:
    """A check, or a check for one subject, that produced no status.

    subject is None when the whole check was skipped (FR-17).
    """

    check_id: str
    subject: str | None
    reason: str

    def to_dict(self):
        """Return the record with the keys of DATA-13."""
        return {
            "check_id": self.check_id,
            "subject": self.subject,
            "reason": self.reason,
        }


def make_finding(check_id, status, target, subject, evidence, explanation,
                 scan_timestamp, severity=None):
    """Create a Finding and check that it follows the SRS.

    target: the normalized URL the user gave, that is
    ValidatedTarget.normalized_url of the scan's first target.
    subject: build it with one of the subject helpers below.
    severity: None for the default from Section 3.4, or a value from
    the configuration (use severity_for()).
    A PASS finding always gets the remediation "No action needed."
    """
    info = _check_info(check_id)
    _require_status(check_id, status)
    _require_text("target", target)
    _require_text("subject", subject)
    _require_text("evidence", evidence)
    _require_text("explanation", explanation)
    _require_text("scan_timestamp", scan_timestamp)

    severity = severity or info.default_severity
    if severity not in SEVERITIES:
        raise ValueError(f"Unknown severity '{severity}' for {check_id}.")

    remediation = PASS_REMEDIATION if status == PASS else info.remediation
    return Finding(
        finding_id=make_finding_id(check_id, target, subject),
        check_id=check_id,
        check_name=info.name,
        status=status,
        severity=severity,
        target=target,
        subject=subject,
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
        scan_timestamp=scan_timestamp,
    )


def make_skipped(check_id, reason, subject=None):
    """Create a SkippedCheck with one allowed reason (FR-17)."""
    _check_info(check_id)
    if reason not in SKIP_REASONS:
        raise ValueError(
            f"Unknown skip reason '{reason}'. Allowed: "
            f"{', '.join(SKIP_REASONS)}."
        )
    if subject is not None:
        _require_text("subject", subject)
    return SkippedCheck(check_id=check_id, subject=subject, reason=reason)


def choose_skip_reason(reasons):
    """Return the highest-priority reason from a group of reasons.

    FR-17 allows exactly one reason per skipped check. For example, a
    check that is both disabled and not applicable over HTTP is
    recorded as "disabled".
    """
    for reason in SKIP_REASONS:
        if reason in reasons:
            return reason
    raise ValueError("No allowed skip reason was given.")


def make_finding_id(check_id, target, subject):
    """Return the stable finding ID "check_id|target|subject" (FR-19).

    A "|" inside the subject (possible in a cookie name) is written as
    %7C, so the ID always splits into exactly three parts.
    """
    _check_info(check_id)
    _require_text("target", target)
    _require_text("subject", subject)
    return f"{check_id}|{target}|{subject.replace('|', '%7C')}"


def header_subject(header_name):
    """Subject for a header check: the header name in lower case."""
    _require_text("header name", header_name)
    return header_name.strip().lower()


def cookie_subject(cookie_name, path):
    """Subject for a cookie check: "name;path", e.g. "token;/" (FR-19).

    path is None when the cookie has no Path attribute, which gives
    "token;(none)".
    """
    _require_text("cookie name", cookie_name)
    return f"{cookie_name};{path if path is not None else SUBJECT_NO_PATH}"


def redirect_subject(location_host):
    """Subject for GEN-02: the Location host, or "(invalid)" if none.

    Pass RedirectNotFollowed.location_host from http_client.py.
    """
    return location_host if location_host else SUBJECT_INVALID_LOCATION


def set_cookie_position_subject(position):
    """Subject for GEN-03 on an unreadable Set-Cookie: "set-cookie#N".

    position counts the Set-Cookie headers from 1, in the order received.
    """
    if isinstance(position, bool) or not isinstance(position, int) \
            or position < 1:
        raise ValueError("position must be a whole number of at least 1.")
    return f"set-cookie#{position}"


def severity_for(check_id, config=None):
    """Return the severity to use: the configured one or the default.

    The configuration may change severities of configurable checks only
    (FR-33). GEN-01 to GEN-03 and CK-00 always use their defaults.
    """
    info = _check_info(check_id)
    if config is not None and check_id in config.checks:
        configured = config.checks[check_id].severity
        if configured is not None:
            return configured
    return info.default_severity


def utc_timestamp(moment=None):
    """Return a UTC time in ISO 8601 form, e.g. "2026-12-16T15:35:00Z".

    Call it once at the start of a scan and give the same value to every
    finding of that scan.
    """
    moment = moment or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def finding_from_dict(data):
    """Rebuild a Finding from a dict read from a JSON report or baseline.

    Raises ValueError if a field is missing, or if the stored ID does
    not match its check ID, target and subject.
    """
    missing = [name for name in FINDING_FIELDS if name not in data]
    if missing:
        raise ValueError(f"Finding is missing field(s): {', '.join(missing)}.")
    finding = Finding(**{name: data[name] for name in FINDING_FIELDS})
    _check_info(finding.check_id)
    _require_status(finding.check_id, finding.status)
    expected = make_finding_id(finding.check_id, finding.target,
                               finding.subject)
    if finding.finding_id != expected:
        raise ValueError(f"Finding ID '{finding.finding_id}' does not match "
                         f"its check, target and subject.")
    return finding


def _check_info(check_id):
    """Return the CheckInfo for check_id, or raise ValueError."""
    if check_id not in CHECKS:
        raise ValueError(f"Unknown check ID '{check_id}'.")
    return CHECKS[check_id]


def _require_status(check_id, status):
    """Check the status is allowed for this check."""
    if status not in STATUSES:
        raise ValueError(
            f"Unknown status '{status}'. Allowed: {', '.join(STATUSES)}."
        )
    fixed = FIXED_STATUS.get(check_id)
    if fixed is not None and status != fixed:
        raise ValueError(f"{check_id} findings always have status {fixed}.")


def _require_text(label, value):
    """Check that value is non-empty text."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"The finding's {label} must be non-empty text.")


def _check_catalogue():
    """Make sure CHECKS lists exactly the checks known to config.py.

    This runs once when the module is imported, so a check added to one
    file but not the other is noticed at once.
    """
    known = set(ALWAYS_ON_CHECKS) | set(CONFIGURABLE_CHECKS)
    if set(CHECKS) != known:
        raise RuntimeError("findings.CHECKS does not match the check lists "
                           "in config.py.")
    for check_id in CORE_CHECKS + ALWAYS_ON_CHECKS:
        if CHECKS[check_id].level != "Core":
            raise RuntimeError(f"{check_id} must be marked Core.")


_check_catalogue()
