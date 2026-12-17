"""Apply the TLS rules of SRS Sections 3.4, 3.4.1 and 3.5.

This module reads the TlsRecord from tls_inspector.py and facts about
the scan, and returns findings and skipped checks. It never sends
network requests (NFR-03).

Checks done here:
- TLS-01: HTTPS in use (by the scheme of the final URL);
- TLS-03: certificate trusted and matches host name (Section 3.4.1).

The optional checks TLS-02 and TLS-04 are not implemented yet. While
they are disabled they are listed as skipped with the reason
"disabled" (FR-12); config.py refuses to enable them.

Findings describe configuration observations only. They never say that
an application is vulnerable, exploitable or secure (FR-20, SAFE-11).

SRS references: FR-15, FR-16, FR-17, SAFE-16, Section 3.4,
Section 3.4.1, Section 3.5, Section 6.3.
"""

from dataclasses import dataclass, field

from ..findings import (
    FAIL,
    PASS,
    REVIEW,
    SKIP_CHECK_FAILED,
    SKIP_DISABLED,
    SKIP_NO_RESPONSE,
    SKIP_NOT_APPLICABLE_HTTP,
    SUBJECT_TLS,
    make_finding,
    make_skipped,
    severity_for,
)

# The TLS checks, in SRS order. TLS-02 and TLS-04 are optional and not
# implemented yet.
TLS_CHECKS = ["TLS-01", "TLS-02", "TLS-03", "TLS-04"]

# At most this many covered host names are shown in evidence.
MAX_SHOWN_NAMES = 5


@dataclass
class TlsCheckResults:
    """What run_tls_checks() produced.

    findings: Finding objects.
    skipped: SkippedCheck objects.
    evaluated: check IDs that produced a result, in SRS order.
    """

    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    evaluated: list = field(default_factory=list)


@dataclass
class _Context:
    """Values every check needs, bundled to keep argument lists short."""

    tls: object  # tls_inspector.TlsRecord, or None if none was made
    config: object  # config.Config
    target: str  # normalized URL the user gave (FR-19)
    final_scheme: str | None  # "http", "https", or None
    timestamp: str
    usable_response: bool
    lab_option_used: bool
    results: TlsCheckResults

    def add(self, check_id, status, evidence, explanation):
        """Create one finding with the subject "tls" and store it."""
        self.results.findings.append(make_finding(
            check_id, status, self.target, SUBJECT_TLS, evidence,
            explanation, self.timestamp, severity_for(check_id, self.config),
        ))
        if check_id not in self.results.evaluated:
            self.results.evaluated.append(check_id)

    def skip(self, check_id, reason):
        """Skip a whole check (subject null) with one reason."""
        self.results.skipped.append(make_skipped(check_id, reason))


def run_tls_checks(tls_record, config, target, final_scheme, scan_timestamp,
                   usable_response, lab_option_used):
    """Run TLS-01 and TLS-03 and list TLS-02 and TLS-04 as skipped.

    tls_record: the TlsRecord from tls_inspector.inspect_tls(), or None
    when no separate connection was opened.
    config: the loaded Config.
    target: the normalized URL the user gave
    (ValidatedTarget.normalized_url).
    final_scheme: "http" or "https" of the final URL
    (ResponseRecord.scheme); None if there was no usable response.
    scan_timestamp: one value from findings.utc_timestamp() per scan.
    usable_response: True if http_client.fetch() returned a response.
    lab_option_used: True if --lab-allow-self-signed relaxed a GET
    (ResponseRecord.lab_option_used).
    """
    if usable_response and final_scheme not in ("http", "https"):
        raise ValueError("final_scheme must be 'http' or 'https' when a "
                         "usable response was received.")
    ctx = _Context(tls_record, config, target, final_scheme, scan_timestamp,
                   usable_response, lab_option_used, TlsCheckResults())

    rules = {"TLS-01": check_https_in_use, "TLS-03": check_certificate}
    for check_id in TLS_CHECKS:
        if not config.is_enabled(check_id):
            ctx.skip(check_id, SKIP_DISABLED)
        elif check_id in rules:
            rules[check_id](ctx)
        else:
            raise RuntimeError(f"{check_id} is enabled but not implemented.")
    return ctx.results


def check_https_in_use(ctx):
    """TLS-01: PASS when the final URL uses https, REVIEW for http."""
    if not ctx.usable_response:
        ctx.skip("TLS-01", SKIP_NO_RESPONSE)
    elif ctx.final_scheme == "https":
        ctx.add("TLS-01", PASS, "Final URL uses https",
                "The page was served over HTTPS, so traffic between the "
                "browser and the server is encrypted.")
    else:
        ctx.add("TLS-01", REVIEW, "Final URL uses http",
                "The page was served over plain HTTP, so traffic is not "
                "encrypted. This is common in local labs; a person should "
                "decide whether HTTPS is expected here.")


def check_certificate(ctx):
    """TLS-03: decide the result by the steps of Section 3.4.1.

    Without a usable response, only step 1 (a certificate that could
    not be verified) gives a finding; otherwise TLS-03 is skipped with
    no_response. Over HTTP it is skipped with not_applicable_http.
    """
    tls = ctx.tls
    if not ctx.usable_response:
        if tls is not None and tls.verification_failed:
            _certificate_not_verified(ctx)  # step 1
        else:
            ctx.skip("TLS-03", SKIP_NO_RESPONSE)  # steps 3 and 4
        return

    if ctx.final_scheme == "http":
        ctx.skip("TLS-03", SKIP_NOT_APPLICABLE_HTTP)
    elif tls is None:
        raise ValueError("A TlsRecord is needed for TLS-03 when the final "
                         "URL uses https (Section 3.4.1, step 2).")
    elif tls.verified:
        _certificate_verified(ctx)  # step 2
    elif tls.verification_failed:
        _certificate_not_verified(ctx)  # step 2
    else:
        ctx.skip("TLS-03", SKIP_CHECK_FAILED)  # step 3


def _certificate_verified(ctx):
    """TLS-03 PASS, with the certificate details as evidence (FR-15)."""
    ctx.add("TLS-03", PASS,
            f"Certificate for {_where(ctx.tls)} was verified; "
            f"{_details(ctx.tls)}",
            "The certificate comes from a trusted issuer and covers this "
            "host name, so the browser can confirm which server it is "
            "talking to.")


def _certificate_not_verified(ctx):
    """TLS-03 REVIEW with the lab option, FAIL without it."""
    reason = ctx.tls.verify_reason or "other"
    evidence = (f"Certificate for {_where(ctx.tls)} could not be verified "
                f"(reason: {reason}); certificate details unavailable")
    if ctx.lab_option_used:
        ctx.add("TLS-03", REVIEW, evidence + "; lab option used",
                f"The certificate is not trusted ({_reason_words(reason)}). "
                "The scan continued only because --lab-allow-self-signed "
                "was given for this lab target; browsers would show a "
                "warning.")
    else:
        ctx.add("TLS-03", FAIL, evidence,
                "The certificate is not trusted, so browsers cannot "
                f"confirm the server's identity ({_reason_words(reason)}).")


def _where(tls):
    """Return "host:port", with brackets around an IPv6 address."""
    host = f"[{tls.host}]" if ":" in tls.host else tls.host
    return f"{host}:{tls.port}"


def _details(tls):
    """Describe the protocol and certificate; missing parts say so."""
    names = tls.host_names[:MAX_SHOWN_NAMES]
    covers = ", ".join(names) if names else "unavailable"
    extra = len(tls.host_names) - len(names)
    if extra > 0:
        covers += f" and {extra} more"
    return (f"protocol {tls.protocol or 'unavailable'}; "
            f"subject {tls.subject or 'unavailable'}; "
            f"issuer {tls.issuer or 'unavailable'}; "
            f"covers {covers}; "
            f"expires {tls.expires_at or 'unavailable'}")


def _reason_words(reason):
    """Explain a fixed verification reason in plain words."""
    words = {
        "self_signed": "the certificate is self-signed",
        "expired": "the certificate has expired",
        "hostname_mismatch": "the certificate does not cover this host name",
        "untrusted_issuer": "the issuer is not in the trust store",
    }
    return words.get(reason, "the verification error was of another kind")
