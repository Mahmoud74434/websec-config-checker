"""Apply the header rules of SRS Section 3.4 to a recorded response.

This module reads a ResponseRecord from http_client.py and returns
findings and skipped checks. It never sends network requests (NFR-03).

Checks done here:
- GEN-01: status code of the last response;
- GEN-02: a redirect that was not followed;
- GEN-03: an unreadable Strict-Transport-Security max-age;
- HDR-01 to HDR-04: the core security-header checks.

The optional checks HDR-05 to HDR-07 are not implemented yet. While
they are disabled they are listed as skipped with the reason
"disabled" (FR-12); config.py refuses to enable them.

Findings describe configuration observations only. They never say that
an application is vulnerable, exploitable or secure (FR-20, SAFE-11).

SRS references: FR-10, FR-11, FR-12, FR-16, FR-17, FR-32, Section 3.4,
Section 3.5.
"""

import re
from dataclasses import dataclass, field

from ..findings import (
    FAIL,
    PASS,
    REVIEW,
    SKIP_CHECK_FAILED,
    SKIP_DISABLED,
    SKIP_NOT_APPLICABLE_HTTP,
    SUBJECT_STATUS,
    header_subject,
    make_finding,
    make_skipped,
    redirect_subject,
    severity_for,
)

# Header checks handled by this module, in SRS order.
HEADER_CHECKS = ["HDR-01", "HDR-02", "HDR-03", "HDR-04",
                 "HDR-05", "HDR-06", "HDR-07"]

HSTS = "strict-transport-security"
CSP = "content-security-policy"
CSP_REPORT_ONLY = "content-security-policy-report-only"
XCTO = "x-content-type-options"
XFO = "x-frame-options"

# 180 days in seconds (HDR-01).
MIN_HSTS_MAX_AGE = 15552000

# CSP keywords that weaken script protection (HDR-02).
RISKY_CSP_KEYWORDS = ["'unsafe-inline'", "'unsafe-eval'"]

WHOLE_NUMBER = re.compile(r"[0-9]+")


@dataclass
class HeaderCheckResults:
    """What run_header_checks() produced.

    findings: Finding objects.
    skipped: SkippedCheck objects.
    evaluated: check IDs that ran on the response, in SRS order.
    """

    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    evaluated: list = field(default_factory=list)


@dataclass
class _Context:
    """Values every check needs, bundled to keep argument lists short."""

    record: object  # http_client.ResponseRecord
    config: object  # config.Config
    target: str  # normalized URL the user gave (FR-19)
    timestamp: str
    results: HeaderCheckResults

    def add(self, check_id, status, subject, evidence, explanation):
        """Create one finding and store it."""
        self.results.findings.append(make_finding(
            check_id, status, self.target, subject, evidence, explanation,
            self.timestamp, severity_for(check_id, self.config),
        ))

    def skip(self, check_id, reason, subject=None):
        """Store one skipped-check record."""
        self.results.skipped.append(make_skipped(check_id, reason, subject))

    def evaluated(self, check_id):
        """Record that check_id ran on the response."""
        if check_id not in self.results.evaluated:
            self.results.evaluated.append(check_id)


def run_header_checks(record, config, target, scan_timestamp):
    """Run GEN-01, GEN-02 and every header check on one response.

    record: the ResponseRecord from http_client.fetch().
    config: the loaded Config.
    target: the normalized URL the user gave
    (ValidatedTarget.normalized_url).
    scan_timestamp: one value from findings.utc_timestamp() per scan.
    """
    ctx = _Context(record, config, target, scan_timestamp,
                   HeaderCheckResults())
    check_status_code(ctx)
    check_redirect_not_followed(ctx)
    ctx.evaluated("GEN-03")  # always evaluated on a usable response

    rules = {
        "HDR-01": check_hsts,
        "HDR-02": check_csp,
        "HDR-03": check_content_type_options,
        "HDR-04": check_framing,
    }
    for check_id in HEADER_CHECKS:
        if not config.is_enabled(check_id):
            ctx.skip(check_id, SKIP_DISABLED)
        elif check_id in rules:
            rules[check_id](ctx)
        else:
            raise RuntimeError(f"{check_id} is enabled but not implemented.")
    return ctx.results


def check_status_code(ctx):
    """GEN-01: 2xx is PASS; 3xx, 4xx and 5xx are REVIEW."""
    ctx.evaluated("GEN-01")
    code = ctx.record.status_code
    evidence = f"Status code {code} {ctx.record.reason}".strip()
    if 200 <= code <= 299:
        ctx.add("GEN-01", PASS, SUBJECT_STATUS, evidence,
                "The page answered normally, so the headers checked are "
                "those of a normal application page.")
    else:
        ctx.add("GEN-01", REVIEW, SUBJECT_STATUS, evidence,
                "The last response was a redirect or an error page. Its "
                "headers may differ from those of the real application "
                "page, so a person should confirm the right URL was "
                "scanned.")


def check_redirect_not_followed(ctx):
    """GEN-02: record a redirect that http_client.py did not follow."""
    ctx.evaluated("GEN-02")
    refusal = ctx.record.redirect_not_followed
    if refusal is None:
        return
    host = refusal.location_host or "none"
    ctx.add("GEN-02", REVIEW, redirect_subject(refusal.location_host),
            f"Redirect not followed: reason {refusal.reason}, Location "
            f"host {host}",
            "The response asked the client to go to another URL, but the "
            "tool did not follow it, so the checks describe the redirect "
            "response rather than the page it points to.")


def check_hsts(ctx):
    """HDR-01: Strict-Transport-Security, evaluated over HTTPS only."""
    if ctx.record.scheme != "https":
        ctx.skip("HDR-01", SKIP_NOT_APPLICABLE_HTTP)
        return
    subject = header_subject(HSTS)
    values = ctx.record.header_values(HSTS)
    if len(values) > 1:
        _repeated(ctx, "HDR-01", subject, "Strict-Transport-Security",
                  len(values))
        return
    if not values:
        ctx.evaluated("HDR-01")
        ctx.add("HDR-01", FAIL, subject, "Header not present in response",
                "No Strict-Transport-Security header was observed. This "
                "header tells browsers to use only HTTPS for this site in "
                "future visits.")
        return

    max_age = _hsts_max_age(values[0])
    if max_age is None:
        ctx.add("GEN-03", REVIEW, subject,
                "The Strict-Transport-Security header has no readable "
                "max-age",
                "The max-age setting could not be read as a whole number "
                "of seconds, so the HSTS rule could not be applied.")
        ctx.skip("HDR-01", SKIP_CHECK_FAILED, subject)
        return

    ctx.evaluated("HDR-01")
    _hsts_finding(ctx, subject, values[0], max_age)


def _hsts_finding(ctx, subject, value, max_age):
    """Add the HDR-01 finding for a readable max-age."""
    evidence = f"Value is '{value}' (max-age {max_age} seconds)"
    if max_age >= MIN_HSTS_MAX_AGE:
        ctx.add("HDR-01", PASS, subject, evidence,
                "Browsers are told to use only HTTPS for this site for at "
                "least 180 days.")
    else:
        ctx.add("HDR-01", REVIEW, subject, evidence,
                "Browsers are told to use only HTTPS for this site, but for "
                "less than 180 days. A person should decide whether this "
                "short period is intended.")


def _hsts_max_age(value):
    """Return the max-age of an HSTS value as an int, or None.

    None means there is no max-age, or it is not a whole number.
    """
    for directive in value.split(";"):
        name, _, raw = directive.partition("=")
        if name.strip().lower() == "max-age":
            number = raw.strip().strip('"')
            if WHOLE_NUMBER.fullmatch(number):
                return int(number)
            return None
    return None


def check_csp(ctx):
    """HDR-02: Content-Security-Policy present and without risky keywords."""
    ctx.evaluated("HDR-02")
    subject = header_subject(CSP)
    values = ctx.record.header_values(CSP)
    if len(values) > 1:
        _repeated(ctx, "HDR-02", subject, "Content-Security-Policy",
                  len(values))
        return
    if not values:
        _csp_absent(ctx, subject)
        return

    risky = _risky_csp_keywords(values[0])
    evidence = f"Value is '{values[0]}'"
    if risky:
        ctx.add("HDR-02", REVIEW, subject, evidence,
                f"A Content-Security-Policy was observed, but it allows "
                f"{' and '.join(risky)} in script-src or default-src, which "
                "weakens the limits it places on scripts. A person should "
                "decide whether this is needed.")
    else:
        ctx.add("HDR-02", PASS, subject, evidence,
                "A Content-Security-Policy was observed without "
                "'unsafe-inline' or 'unsafe-eval' in script-src or "
                "default-src. The tool does not judge the rest of the "
                "policy.")


def _csp_absent(ctx, subject):
    """Add the HDR-02 finding when no enforced CSP header was sent."""
    if ctx.record.header_count(CSP_REPORT_ONLY) > 0:
        ctx.add("HDR-02", REVIEW, subject,
                "Only Content-Security-Policy-Report-Only is sent",
                "The policy is in report-only mode, so browsers report "
                "problems but do not block anything. A person should "
                "decide whether it is ready to be enforced.")
        return
    ctx.add("HDR-02", FAIL, subject, "Header not present in response",
            "No Content-Security-Policy header was observed. This header "
            "limits which scripts and resources a page may load. A policy "
            "set in an HTML meta tag is not checked by this tool. Its "
            "absence is a missing protective setting, not proof of an "
            "exploitable flaw.")


def _risky_csp_keywords(value):
    """Return the risky keywords found in script-src or default-src."""
    found = []
    for name, sources in _csp_directives(value).items():
        if name not in ("script-src", "default-src"):
            continue
        for keyword in RISKY_CSP_KEYWORDS:
            if keyword in sources and keyword not in found:
                found.append(keyword)
    return found


def _csp_directives(value):
    """Split a CSP value into {directive name: list of lower-case sources}.

    When a directive appears twice, browsers use the first one, so later
    copies are ignored.
    """
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().lower().split()
        if tokens and tokens[0] not in directives:
            directives[tokens[0]] = tokens[1:]
    return directives


def check_content_type_options(ctx):
    """HDR-03: X-Content-Type-Options must be exactly "nosniff"."""
    ctx.evaluated("HDR-03")
    subject = header_subject(XCTO)
    values = ctx.record.header_values(XCTO)
    if len(values) > 1:
        _repeated(ctx, "HDR-03", subject, "X-Content-Type-Options",
                  len(values))
        return
    if not values:
        ctx.add("HDR-03", FAIL, subject, "Header not present in response",
                "No X-Content-Type-Options header was observed. Without "
                "'nosniff', browsers may guess a file's type instead of "
                "using the type the server declared.")
        return
    evidence = f"Value is '{values[0]}'"
    if values[0].strip().lower() == "nosniff":
        ctx.add("HDR-03", PASS, subject, evidence,
                "The browser is told not to guess file types.")
    else:
        ctx.add("HDR-03", FAIL, subject, evidence,
                "The header is present but its value is not 'nosniff', so "
                "browsers do not apply the protection.")


def check_framing(ctx):
    """HDR-04: CSP frame-ancestors (checked first) or X-Frame-Options."""
    ctx.evaluated("HDR-04")
    csp_values = ctx.record.header_values(CSP)
    if len(csp_values) > 1:
        _repeated(ctx, "HDR-04", header_subject(CSP),
                  "Content-Security-Policy", len(csp_values))
        return
    with_ancestors = [v for v in csp_values
                      if "frame-ancestors" in _csp_directives(v)]
    if with_ancestors:
        ctx.add("HDR-04", PASS, header_subject(CSP),
                f"Content-Security-Policy has frame-ancestors: "
                f"'{with_ancestors[0]}'",
                "The policy states which sites may show this page inside a "
                "frame, which protects against clickjacking.")
        return
    _framing_from_xfo(ctx)


def _framing_from_xfo(ctx):
    """Apply the X-Frame-Options part of HDR-04."""
    subject = header_subject(XFO)
    values = ctx.record.header_values(XFO)
    if len(values) > 1:
        _repeated(ctx, "HDR-04", subject, "X-Frame-Options", len(values))
        return
    if not values:
        ctx.add("HDR-04", FAIL, subject,
                "Neither CSP frame-ancestors nor X-Frame-Options is present",
                "No framing protection was observed, so other sites may be "
                "able to show this page inside a frame (clickjacking).")
        return
    evidence = f"X-Frame-Options value is '{values[0]}'"
    if values[0].strip().upper() in ("DENY", "SAMEORIGIN"):
        ctx.add("HDR-04", PASS, subject, evidence,
                "Browsers are told not to show this page inside frames on "
                "other sites, which protects against clickjacking.")
    else:
        ctx.add("HDR-04", REVIEW, subject, evidence,
                "X-Frame-Options has a value other than DENY or SAMEORIGIN, "
                "which modern browsers may ignore. A person should check "
                "the intended framing rule.")


def _repeated(ctx, check_id, subject, display_name, count):
    """Add the REVIEW finding for a repeated header (FR-11)."""
    ctx.evaluated(check_id)
    ctx.add(check_id, REVIEW, subject,
            f"Header {display_name} was sent {count} times",
            "The header was sent more than once, and the tool cannot tell "
            "which copy the browser will use. A person should check that "
            "the copies agree.")
