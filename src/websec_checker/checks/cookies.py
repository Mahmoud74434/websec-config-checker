"""Apply the cookie rules of SRS Section 3.4 to a recorded response.

This module reads the raw Set-Cookie headers of a ResponseRecord from
http_client.py and returns findings and skipped checks. It never sends
network requests (NFR-03).

Checks done here:
- CK-00: no cookies observed;
- CK-01: Secure attribute;
- CK-02: HttpOnly attribute;
- CK-03: SameSite attribute;
- GEN-03: a Set-Cookie header whose first part is not name=value.

Cookie values are never kept, shown or written. Only the cookie name,
its Path and its attributes are used (SAFE-12). Findings describe
configuration observations only; they never say that an application is
vulnerable, exploitable or secure (FR-20, SAFE-11).

SRS references: FR-12, FR-13, FR-14, FR-17, FR-32, Section 3.4,
Section 3.5.
"""

from dataclasses import dataclass, field

from ..findings import (
    FAIL,
    PASS,
    REVIEW,
    SKIP_CHECK_FAILED,
    SKIP_DISABLED,
    SUBJECT_NO_COOKIES,
    cookie_subject,
    make_finding,
    make_skipped,
    set_cookie_position_subject,
    severity_for,
)

# The cookie checks that can be turned off in the configuration.
COOKIE_CHECKS = ["CK-01", "CK-02", "CK-03"]

# Longest SameSite value shown in evidence; longer values are cut.
MAX_SHOWN_SAMESITE = 40


@dataclass
class CookieCheckResults:
    """What run_cookie_checks() produced.

    findings: Finding objects.
    skipped: SkippedCheck objects.
    evaluated: check IDs that ran on the response, in SRS order.
    """

    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    evaluated: list = field(default_factory=list)


@dataclass
class ParsedCookie:
    """The parts of one Set-Cookie header that the checks need.

    The cookie value is deliberately not stored here (SAFE-12).
    """

    name: str
    path: str | None  # None when there is no Path attribute
    secure: bool
    http_only: bool
    same_site: str | None  # None when there is no SameSite attribute
    position: int  # position among the Set-Cookie headers, starting at 1
    times_sent: int = 1  # how often this name and path were set


@dataclass
class _Context:
    """Values every check needs, bundled to keep argument lists short."""

    record: object  # http_client.ResponseRecord
    config: object  # config.Config
    target: str
    timestamp: str
    results: CookieCheckResults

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


def run_cookie_checks(record, config, target, scan_timestamp):
    """Run CK-00 to CK-03 and GEN-03 on the response's cookies.

    record: the ResponseRecord from http_client.fetch().
    config: the loaded Config.
    target: the normalized URL the user gave
    (ValidatedTarget.normalized_url).
    scan_timestamp: one value from findings.utc_timestamp() per scan.
    """
    results = CookieCheckResults()
    ctx = _Context(record, config, target, scan_timestamp, results)
    ctx.evaluated("GEN-03")  # always evaluated on a usable response
    ctx.evaluated("CK-00")

    enabled = [c for c in COOKIE_CHECKS if config.is_enabled(c)]
    for check_id in COOKIE_CHECKS:
        if check_id in enabled:
            ctx.evaluated(check_id)
        else:
            ctx.skip(check_id, SKIP_DISABLED)

    headers = record.set_cookie_headers
    if not headers:
        ctx.add("CK-00", PASS, SUBJECT_NO_COOKIES,
                "No Set-Cookie header in the last response",
                "The response set no cookies, so there were no cookie "
                "attributes to check. Cookies set on other pages or after "
                "login are not seen by this scan.")
        return results

    cookies = _read_all_cookies(ctx, headers, enabled)
    for cookie in cookies:
        _check_one_cookie(ctx, cookie, enabled)
    return results


def _read_all_cookies(ctx, headers, enabled):
    """Parse every Set-Cookie header without merging cookie occurrences.

    Returns the readable cookies in response order. Each occurrence is
    checked separately, so repeated name and Path pairs get unique finding
    IDs (FR-13, FR-19).
    An unreadable header gives GEN-03, and the enabled cookie checks are
    skipped for it with check_failed (FR-32).
    """
    cookies = []
    counts = {}
    for position, header in enumerate(headers, start=1):
        cookie = parse_set_cookie(header, position)
        if cookie is None:
            _unreadable(ctx, position, enabled)
            continue
        key = (cookie.name, cookie.path)
        counts[key] = counts.get(key, 0) + 1
        cookies.append(cookie)
    for cookie in cookies:
        cookie.times_sent = counts[(cookie.name, cookie.path)]
    return cookies


def _unreadable(ctx, position, enabled):
    """Record GEN-03 for an unreadable Set-Cookie header."""
    subject = set_cookie_position_subject(position)
    ctx.add("GEN-03", REVIEW, subject,
            f"Set-Cookie header number {position} has no name=value part",
            "The cookie's name could not be read, so its Secure, HttpOnly "
            "and SameSite attributes were not checked.")
    for check_id in enabled:
        ctx.skip(check_id, SKIP_CHECK_FAILED, subject)


def parse_set_cookie(header, position=1):
    """Read one raw Set-Cookie header into a ParsedCookie, or None.

    None means the first part is not name=value with a non-empty name
    (GEN-03). The value after "=" is read past and never kept.
    Attribute names and the SameSite value are compared without regard
    to case (FR-13). When an attribute appears twice, the last one wins.
    """
    parts = header.split(";")
    name, equals, _value = parts[0].partition("=")
    name = name.strip()
    if not equals or not name:
        return None

    path = None
    same_site = None
    flags = set()
    for part in parts[1:]:
        attr_name, has_value, attr_value = part.partition("=")
        attr_name = attr_name.strip().lower()
        if attr_name == "path":
            path = attr_value.strip()
        elif attr_name == "samesite":
            same_site = attr_value.strip() if has_value else ""
        elif attr_name in ("secure", "httponly"):
            flags.add(attr_name)
    return ParsedCookie(name=name, path=path, secure="secure" in flags,
                        http_only="httponly" in flags, same_site=same_site,
                        position=position)


def _check_one_cookie(ctx, cookie, enabled):
    """Apply each enabled cookie check to one cookie."""
    subject = cookie_subject(cookie.name, cookie.path)
    if cookie.times_sent > 1:
        subject += f";header-{cookie.position}"
    label = _cookie_label(cookie)
    rules = {
        "CK-01": _check_secure,
        "CK-02": _check_http_only,
        "CK-03": _check_same_site,
    }
    for check_id in enabled:
        rules[check_id](ctx, cookie, subject, label)


def _cookie_label(cookie):
    """Describe a cookie for evidence, without its value.

    Example: "Set-Cookie for 'token' (Path=/)".
    """
    path = f"Path={cookie.path}" if cookie.path is not None else "no Path"
    return f"Set-Cookie for '{cookie.name}' ({path})"


def _evidence(cookie, label, observation):
    """Join the label and what was observed, noting any repetition."""
    text = f"{label} {observation}"
    if cookie.times_sent > 1:
        text += (f" (Set-Cookie header {cookie.position}; this name and "
                 f"Path appeared {cookie.times_sent} times)")
    return text


def _check_secure(ctx, cookie, subject, label):
    """CK-01: Secure present is PASS; absent depends on HTTP or HTTPS."""
    if cookie.secure:
        ctx.add("CK-01", PASS, subject,
                _evidence(cookie, label, "has the Secure attribute"),
                "The browser is told to send this cookie only over HTTPS.")
    elif ctx.record.scheme == "https":
        ctx.add("CK-01", FAIL, subject,
                _evidence(cookie, label, "has no Secure attribute"),
                "The page uses HTTPS, but the cookie lacks the Secure "
                "attribute, so a browser may also send it over plain HTTP.")
    else:
        ctx.add("CK-01", REVIEW, subject,
                _evidence(cookie, label, "has no Secure attribute"),
                "The cookie lacks the Secure attribute. The page was served "
                "over plain HTTP, so a person should decide whether the "
                "site is meant to use HTTPS.")


def _check_http_only(ctx, cookie, subject, label):
    """CK-02: HttpOnly present is PASS; absent is REVIEW."""
    if cookie.http_only:
        ctx.add("CK-02", PASS, subject,
                _evidence(cookie, label, "has the HttpOnly attribute"),
                "Page scripts cannot read this cookie.")
    else:
        ctx.add("CK-02", REVIEW, subject,
                _evidence(cookie, label, "has no HttpOnly attribute"),
                "Without HttpOnly, page scripts can read this cookie. Some "
                "cookies are meant to be read by scripts, so a person "
                "should judge whether this one is.")


def _check_same_site(ctx, cookie, subject, label):
    """CK-03: Strict or Lax is PASS; None needs Secure; others REVIEW."""
    value = cookie.same_site
    if value is None:
        ctx.add("CK-03", REVIEW, subject,
                _evidence(cookie, label, "has no SameSite attribute"),
                "Without SameSite, browsers apply their own default, which "
                "differs between browsers, so a person should confirm the "
                "intended setting.")
        return
    lowered = value.lower()
    if lowered in ("strict", "lax"):
        ctx.add("CK-03", PASS, subject,
                _evidence(cookie, label, f"has SameSite={value}"),
                "The browser limits when this cookie is sent with requests "
                "started by other sites.")
    elif lowered == "none":
        _same_site_none(ctx, cookie, subject, label, value)
    else:
        shown = _shown_same_site(value)
        ctx.add("CK-03", REVIEW, subject,
                _evidence(cookie, label,
                          f"has an unrecognized SameSite value {shown}"),
                "Browsers ignore SameSite values other than Strict, Lax "
                "and None and apply their own default, so a person should "
                "correct the value.")


def _same_site_none(ctx, cookie, subject, label, value):
    """CK-03 for SameSite=None: REVIEW with Secure, FAIL without it."""
    if cookie.secure:
        ctx.add("CK-03", REVIEW, subject,
                _evidence(cookie, label,
                          f"has SameSite={value} and the Secure attribute"),
                "The cookie is sent with requests started by other sites. "
                "This is sometimes needed, so a person should confirm it "
                "is intended.")
    else:
        ctx.add("CK-03", FAIL, subject,
                _evidence(cookie, label,
                          f"has SameSite={value} without the Secure "
                          "attribute"),
                "SameSite=None is only accepted by modern browsers when the "
                "cookie also has the Secure attribute, so this setting does "
                "not work as written.")


def _shown_same_site(value):
    """Return a SameSite value quoted for evidence, cut if very long."""
    if not value:
        return "(empty)"
    if len(value) > MAX_SHOWN_SAMESITE:
        value = value[:MAX_SHOWN_SAMESITE] + "..."
    return f"'{value}'"
