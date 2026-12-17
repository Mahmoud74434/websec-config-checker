"""Send the scan's GET requests and record the last response.

This module is the only part of the tool that sends HTTP requests. It:

- sends ordinary GET requests only, with no body, credentials or cookies;
- never reads or stores the response body;
- follows redirects by hand, validating and authorizing every new URL
  before it is requested;
- sends at most 6 GET requests per scan, counting redirects and the
  single retry;
- checks that the name ``localhost`` resolves only to loopback addresses;
- verifies TLS certificates unless the lab option was given.

It returns a FetchResult that holds either a ResponseRecord (a usable
response) or a FetchError (no usable response), for later code to turn
into findings, reports and an exit code.

SRS references: FR-07, FR-08, FR-09, SAFE-03, SAFE-06, SAFE-07,
SAFE-09, SAFE-12, SAFE-14, SAFE-16, SAFE-18, NFR-07, ERR-04 to ERR-08,
ERR-13, Section 3.4.1.
"""

import dataclasses
import ipaddress
import socket
import ssl
import warnings
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from .config import ConfigError, normalize_allowlist_entry
from .validation import TargetError, validate_target_url

# Fixed, honest User-Agent so server logs show where traffic came from (A-09).
USER_AGENT = "websec-config-checker/1.0 (authorized testing)"

# One counter for the whole scan, retries included (FR-07, SAFE-09).
MAX_GET_REQUESTS = 6
MAX_REDIRECTS = 5

# Status codes that ask the client to go to the URL in "Location".
REDIRECT_STATUSES = {301, 302, 303, 307, 308}

# Reasons a redirect is not followed (FR-08, GEN-02).
REASON_INVALID_LOCATION = "invalid_location"
REASON_NOT_AUTHORIZED = "not_authorized"
REASON_LIMIT_REACHED = "limit_reached"

# Exit codes from SRS Section 7.3.
EXIT_REFUSED = 2
EXIT_NO_RESPONSE = 3


@dataclass
class RedirectNotFollowed:
    """A redirect the tool did not follow; later becomes a GEN-02 finding.

    Only the Location host is kept, never the full Location URL, because
    a URL can carry tokens in its query string.
    """

    reason: str  # invalid_location, not_authorized or limit_reached
    location_host: str | None  # None when no host could be read
    message: str


@dataclass
class ResponseRecord:
    """The last response received: a usable response (FR-09).

    Set-Cookie headers are kept apart in set_cookie_headers, not in
    headers, so they are never handled like ordinary header values.
    Header values and raw Set-Cookie values are kept in memory only.
    They are hidden from repr() so they are never printed by accident
    (SAFE-12). The response body is never read.
    """

    url: str  # normalized URL of the last request (the final URL)
    scheme: str
    host: str
    port: int
    status_code: int
    reason: str
    headers: dict = field(repr=False)  # lower-case name -> list of values
    set_cookie_headers: list = field(repr=False)  # raw, in memory only
    requests_sent: int
    redirects_followed: int
    redirect_not_followed: RedirectNotFollowed | None
    resolved_addresses: list
    lab_option_used: bool  # True if any HTTPS GET skipped verification
    notes: list

    def header_values(self, name):
        """Return every value of a header, in the order received.

        Repeated headers stay separate, as FR-11 needs.
        """
        return list(self.headers.get(name.lower(), []))

    def header_count(self, name):
        """Return how many times a header was sent."""
        return len(self.headers.get(name.lower(), []))


@dataclass
class FetchError:
    """No usable response could be obtained.

    error_id and exit_code follow SRS Section 7. For a certificate
    verification failure, tls_reason holds one fixed value from Section
    3.4.1, and url, host and port say where the separate TLS connection
    should go.
    """

    error_id: str  # for example "ERR-06"
    kind: str  # short machine-readable name, for example "timeout"
    exit_code: int
    message: str  # plain words for the user; no traceback, no secrets
    url: str
    host: str
    port: int
    requests_sent: int
    resolved_addresses: list
    retried: bool
    tls_reason: str | None = None


@dataclass
class FetchResult:
    """The outcome of fetch(): exactly one of response or error is set."""

    response: ResponseRecord | None = None
    error: FetchError | None = None

    @property
    def ok(self):
        """True when a usable response was received."""
        return self.response is not None


@dataclass
class _ScanState:
    """Counters shared by every request of one scan."""

    requests_sent: int = 0
    retry_used: bool = False
    redirects_followed: int = 0
    lab_option_used: bool = False
    resolved_addresses: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def fetch(target, config, lab_allow_self_signed=False):
    """Fetch the target, following authorized redirects, and return a result.

    target: a ValidatedTarget from validate_target_url(), so the first
    host has already been authorized before this function runs.
    config: the loaded Config (allowlist and timeout).
    lab_allow_self_signed: True only when the user passed
    --lab-allow-self-signed (SAFE-16).
    """
    state = _ScanState()
    current = target
    while True:
        dns_error = _check_host_addresses(current, state)
        if dns_error is not None:
            return FetchResult(error=dns_error)

        outcome = _send_with_retry(current, config, lab_allow_self_signed,
                                   state)
        if isinstance(outcome, FetchError):
            return FetchResult(error=outcome)

        next_target, not_followed = _next_redirect(outcome, current, config,
                                                   state)
        if next_target is None:
            record = _build_record(outcome, current, state, not_followed)
            return FetchResult(response=record)
        state.redirects_followed += 1
        current = next_target


def _check_host_addresses(target, state):
    """Resolve the host before any request and apply SAFE-18.

    Returns a FetchError, or None when the request may go ahead.
    """
    try:
        addresses = _resolve(target.host, target.port)
    except (socket.gaierror, UnicodeError):
        return _make_error(
            target, state, "ERR-04", "dns_failure", EXIT_NO_RESPONSE,
            f"The host '{target.host}' could not be found. Check the name "
            "and that the lab application is running.",
        )

    if target.is_localhost_name and not all(
            _is_loopback(address) for address in addresses):
        return _make_error(
            target, state, "ERR-13", "localhost_not_loopback", EXIT_REFUSED,
            "The name 'localhost' resolves to an address that is not "
            "loopback, so no request was sent. Check the system's hosts "
            "file, or use 127.0.0.1 instead.",
        )

    for address in addresses:
        if address not in state.resolved_addresses:
            state.resolved_addresses.append(address)
    return None


def _resolve(host, port):
    """Return the IP addresses for host, without duplicates.

    An IP address needs no DNS lookup and is returned as it is.
    """
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = []
    for info in infos:
        address = info[4][0].split("%")[0]  # drop any IPv6 zone ID
        if address not in addresses:
            addresses.append(address)
    return addresses


def _is_loopback(address):
    """Return True if address is a loopback address (A-05)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _send_with_retry(target, config, lab_allow_self_signed, state):
    """Send one GET, retrying once after a timeout or refused connection.

    Returns a response dictionary or a FetchError. The retry is used at
    most once per scan, and only if a request is still left (SAFE-09).
    """
    # On success, value is the response; on failure, it says whether
    # the failure may be retried.
    value, error = _try_once(target, config, lab_allow_self_signed, state)
    if error is None:
        return value

    can_retry = (value and not state.retry_used
                 and state.requests_sent < MAX_GET_REQUESTS)
    if not can_retry:
        return error

    state.retry_used = True
    state.notes.append(f"Request to {target.normalized_url} failed "
                       f"({error.kind}); retried once.")
    value, error = _try_once(target, config, lab_allow_self_signed, state)
    if error is None:
        return value
    error.retried = True
    return error


def _try_once(target, config, lab_allow_self_signed, state):
    """Send one counted GET request.

    Returns (response, None) on success, or (retryable, FetchError).
    """
    state.requests_sent += 1
    relax = lab_allow_self_signed and target.scheme == "https"
    if relax:
        state.lab_option_used = True
    try:
        return _send_get(target.normalized_url, config.timeout_seconds,
                         verify=not relax), None
    except requests.exceptions.RequestException as error:
        return _classify_error(error, target, state, config.timeout_seconds)


def _send_get(url, timeout, verify):
    """Send exactly one GET request and return its status and headers.

    - A new session each time, so no cookie from an earlier response is
      ever sent back (SAFE-14).
    - trust_env=False stops requests from reading proxy settings or a
      .netrc file, which could add credentials.
    - allow_redirects=False: redirects are handled by hand (FR-08).
    - stream=True and closing at once: the body is never downloaded.
    """
    with requests.Session() as session:
        session.trust_env = False
        session.proxies = {}
        session.headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        with warnings.catch_warnings():
            if not verify:
                warnings.simplefilter(
                    "ignore", urllib3.exceptions.InsecureRequestWarning)
            response = session.get(url, allow_redirects=False, stream=True,
                                   timeout=timeout, verify=verify)
        try:
            return {
                "status_code": response.status_code,
                "reason": response.reason or "",
                "headers": _read_headers(response.raw.headers),
            }
        finally:
            response.close()


def _read_headers(raw_headers):
    """Copy headers into a dict: lower-case name -> list of values.

    Reads the raw urllib3 headers with getlist(), because requests joins
    repeated headers into one value (FR-11, FR-13).
    """
    headers = {}
    for name in raw_headers.keys():
        key = name.lower()
        if key not in headers:
            headers[key] = list(raw_headers.getlist(name))
    return headers


def _classify_error(error, target, state, timeout):
    """Turn a requests exception into (retryable, FetchError)."""
    cert_error = _find_cause(error, ssl.SSLCertVerificationError)
    if cert_error is not None:
        reason = map_verify_message(
            getattr(cert_error, "verify_message", None) or str(cert_error))
        fetch_error = _make_error(
            target, state, "ERR-07", "tls_verification_failed",
            EXIT_NO_RESPONSE,
            f"The certificate of {target.host} could not be verified "
            f"({reason.replace('_', ' ')}). For an authorized lab target "
            "with a self-signed certificate, rerun with "
            "--lab-allow-self-signed.",
        )
        fetch_error.tls_reason = reason
        return False, fetch_error

    if (isinstance(error, requests.exceptions.SSLError)
            or _find_cause(error, ssl.SSLError) is not None):
        return False, _make_error(
            target, state, "ERR-07", "tls_error", EXIT_NO_RESPONSE,
            f"The HTTPS connection to {target.host} failed during the TLS "
            "handshake. Check that the server supports TLS 1.2 or later.",
        )
    return _classify_connection_error(error, target, state, timeout)


def _classify_connection_error(error, target, state, timeout):
    """Classify timeouts, refused connections and other failures."""
    where = f"{target.host}:{target.port}"
    if isinstance(error, requests.exceptions.Timeout):
        return True, _make_error(
            target, state, "ERR-06", "timeout", EXIT_NO_RESPONSE,
            f"The request to {where} timed out after {timeout} seconds. "
            'Check the target, or raise "timeout_seconds" in the '
            "configuration (maximum 60).",
        )
    if _find_cause(error, ConnectionRefusedError) is not None:
        return True, _make_error(
            target, state, "ERR-05", "connection_refused", EXIT_NO_RESPONSE,
            f"Nothing is listening at {where}. Start the target "
            "application and try again.",
        )
    return False, _make_error(
        target, state, "ERR-05", "connection_failed", EXIT_NO_RESPONSE,
        f"The connection to {where} failed before a response was "
        "received. Check that the target application is running.",
    )


def _find_cause(error, wanted_type):
    """Search an exception and its causes for one of wanted_type.

    requests wraps the real error several levels deep, for example
    SSLError -> MaxRetryError -> SSLError -> SSLCertVerificationError.
    """
    to_visit = [error]
    seen = set()
    while to_visit:
        current = to_visit.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, wanted_type):
            return current
        to_visit.extend(arg for arg in getattr(current, "args", ())
                        if isinstance(arg, BaseException))
        to_visit.append(getattr(current, "reason", None))
        to_visit.append(current.__cause__)
        to_visit.append(current.__context__)
    return None


def map_verify_message(message):
    """Map a certificate verification message to one fixed reason.

    The reasons come from SRS Section 3.4.1: self_signed, expired,
    hostname_mismatch, untrusted_issuer or other.
    """
    text = (message or "").lower()
    if "self-signed" in text or "self signed" in text:
        return "self_signed"
    if "expired" in text:
        return "expired"
    if "mismatch" in text or "doesn't match" in text:
        return "hostname_mismatch"
    if "issuer" in text or "unable to get" in text or "untrusted" in text:
        return "untrusted_issuer"
    return "other"


def _next_redirect(response, current, config, state):
    """Decide whether to follow a redirect (FR-08).

    Returns (next_target, None) to follow it, (None, RedirectNotFollowed)
    when it is refused, or (None, None) when there is no redirect.
    """
    if response["status_code"] not in REDIRECT_STATUSES:
        return None, None
    locations = response["headers"].get("location", [])
    if not locations:
        return None, None  # a 3xx without Location is the last response

    new_url = urljoin(current.normalized_url, locations[-1].strip())
    next_target, refusal = _check_location(new_url, config)
    if refusal is not None:
        return None, refusal

    if (state.redirects_followed >= MAX_REDIRECTS
            or state.requests_sent >= MAX_GET_REQUESTS):
        return None, RedirectNotFollowed(
            REASON_LIMIT_REACHED, next_target.host,
            "The redirect was not followed because the limit of 5 "
            "redirects or 6 GET requests was reached.",
        )
    return next_target, None


def _check_location(new_url, config):
    """Validate and authorize a redirect URL, in the order of FR-08.

    Returns (ValidatedTarget, None) or (None, RedirectNotFollowed).
    validate_target_url() raises the same TargetError for an invalid URL
    and for an unauthorized host, so to tell them apart the URL is
    checked again with only its own host allowed: if it passes then,
    the only problem was authorization.
    """
    try:
        return validate_target_url(new_url, config), None
    except TargetError:
        pass

    host = _location_host(new_url)
    if host is not None:
        trial = dataclasses.replace(config, allowlist=[host])
        try:
            validate_target_url(new_url, trial)
            return None, RedirectNotFollowed(
                REASON_NOT_AUTHORIZED, host,
                f"The redirect to '{host}' was not followed because that "
                "host is not localhost or on the allowlist.",
            )
        except TargetError:
            pass
    return None, RedirectNotFollowed(
        REASON_INVALID_LOCATION, host,
        "The redirect was not followed because its Location is not a "
        "valid http or https URL.",
    )


def _location_host(url):
    """Return the normalized host of url, or None if there is none."""
    try:
        hostname = urlsplit(url).hostname
    except ValueError:
        return None
    if not hostname:
        return None
    try:
        return normalize_allowlist_entry(hostname, "redirect")
    except ConfigError:
        return None


def _build_record(response, target, state, not_followed):
    """Build the ResponseRecord for the last response received."""
    headers = response["headers"]
    set_cookies = headers.pop("set-cookie", [])
    return ResponseRecord(
        url=target.normalized_url,
        scheme=target.scheme,
        host=target.host,
        port=target.port,
        status_code=response["status_code"],
        reason=response["reason"],
        headers=headers,
        set_cookie_headers=set_cookies,
        requests_sent=state.requests_sent,
        redirects_followed=state.redirects_followed,
        redirect_not_followed=not_followed,
        resolved_addresses=list(state.resolved_addresses),
        lab_option_used=state.lab_option_used,
        notes=list(state.notes),
    )


def _make_error(target, state, error_id, kind, exit_code, message):
    """Build a FetchError with the scan's current counters."""
    return FetchError(
        error_id=error_id,
        kind=kind,
        exit_code=exit_code,
        message=message,
        url=target.normalized_url,
        host=target.host,
        port=target.port,
        requests_sent=state.requests_sent,
        resolved_addresses=list(state.resolved_addresses),
        retried=state.retry_used,
    )
