"""Open one separate, verifying TLS connection and record what it shows.

This module is used for TLS-03 (and TLS-02 and TLS-04 if they are ever
implemented). It follows SRS Section 3.4.1:

- it makes exactly one TLS handshake to the given host and port;
- it always verifies the certificate against the system trust store and
  the host name, even when the lab option relaxed the GET requests;
- it sends no HTTP request and reads no data (NFR-07);
- it never retries and does not count towards the 6 GET requests;
- it does not list ciphers or protocol versions;
- it does not decide findings or exit codes; checks/tls.py and the
  command-line code do that.

The result is a TlsRecord. Certificate details are public information,
so they may be shown in reports. Nothing secret is read or stored.

SRS references: FR-15, NFR-07, SAFE-16, Section 3.4.1, Section 3.5.
"""

import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .http_client import map_verify_message

# The three possible outcomes of the separate connection.
OUTCOME_VERIFIED = "verified"  # handshake and verification succeeded
OUTCOME_VERIFY_FAILED = "verification_failed"  # certificate not verified
OUTCOME_CONNECTION_FAILED = "connection_failed"  # any other failure

# The fixed verification reasons of Section 3.4.1.
VERIFY_REASONS = (
    "self_signed",
    "expired",
    "hostname_mismatch",
    "untrusted_issuer",
    "other",
)

# Short names for failures that are not certificate verification errors
# (Section 3.4.1, step 3). The caller records them in "errors".
KIND_TIMEOUT = "timeout"
KIND_REFUSED = "connection_refused"
KIND_DNS = "dns_failure"
KIND_NOT_LOOPBACK = "localhost_not_loopback"
KIND_TLS_ERROR = "tls_error"  # handshake or protocol error
KIND_CONNECTION = "connection_failed"

# Shorter labels for common certificate name fields, as in "CN=example".
NAME_LABELS = {
    "commonName": "CN",
    "organizationName": "O",
    "organizationalUnitName": "OU",
    "countryName": "C",
    "stateOrProvinceName": "ST",
    "localityName": "L",
}


@dataclass
class TlsRecord:
    """What the separate TLS connection showed.

    When outcome is OUTCOME_VERIFIED, protocol and the certificate
    fields are filled in where the certificate has them. Otherwise they
    are None (an empty list for host_names), which means "unavailable"
    (FR-15): when verification fails, Python gives no certificate
    details.

    verify_reason is set only for OUTCOME_VERIFY_FAILED.
    error_kind is set only for OUTCOME_CONNECTION_FAILED.
    """

    host: str
    port: int
    outcome: str
    message: str  # plain words for the user; no traceback
    protocol: str | None = None  # for example "TLSv1.3"
    subject: str | None = None  # for example "CN=localhost"
    issuer: str | None = None
    host_names: list = field(default_factory=list)  # names it covers
    expires_at: str | None = None  # UTC, e.g. "2027-06-01T12:00:00Z"
    verify_reason: str | None = None
    error_kind: str | None = None

    @property
    def verified(self):
        """True when the certificate was verified."""
        return self.outcome == OUTCOME_VERIFIED

    @property
    def verification_failed(self):
        """True when the certificate could not be verified."""
        return self.outcome == OUTCOME_VERIFY_FAILED

    @property
    def connection_failed(self):
        """True when the connection failed for another reason."""
        return self.outcome == OUTCOME_CONNECTION_FAILED


def inspect_tls(host, port, timeout):
    """Make one verifying TLS handshake and return a TlsRecord.

    host: the authorized host, normalized as in ValidatedTarget.host or
    ResponseRecord.host (for example "localhost", "127.0.0.1" or "::1").
    port: the port of that URL, for example 443.
    timeout: seconds to wait, normally config.timeout_seconds.

    This function never raises for network or TLS problems; they are
    returned in the TlsRecord. It raises ValueError only when it is
    called with impossible arguments.
    """
    _check_arguments(host, port, timeout)
    shown_host = f"[{host}]" if ":" in host else host  # brackets for IPv6
    where = f"{shown_host}:{port}"
    try:
        addresses = _resolve(host, port)
    except (socket.gaierror, UnicodeError):
        return _failed(host, port, KIND_DNS,
                       f"The host '{host}' could not be found for the "
                       "separate TLS connection.")

    if host == "localhost" and not all(_is_loopback(a) for a in addresses):
        return _failed(host, port, KIND_NOT_LOOPBACK,
                       "The name 'localhost' resolves to an address that is "
                       "not loopback, so the separate TLS connection was not "
                       "opened.")

    try:
        return _handshake(host, port, addresses, timeout)
    except ssl.SSLCertVerificationError as error:
        return _verify_failed(host, port, error)
    except (TimeoutError, socket.timeout):
        return _failed(host, port, KIND_TIMEOUT,
                       f"The separate TLS connection to {where} timed out "
                       f"after {timeout} seconds.")
    except ConnectionRefusedError:
        return _failed(host, port, KIND_REFUSED,
                       f"The separate TLS connection to {where} was "
                       "refused.")
    except ssl.SSLError:
        return _failed(host, port, KIND_TLS_ERROR,
                       f"The TLS handshake with {where} failed. The server "
                       "may support only old TLS versions, or it may not "
                       "speak TLS on this port.")
    except OSError:
        return _failed(host, port, KIND_CONNECTION,
                       f"The separate TLS connection to {where} failed "
                       "before the handshake finished.")


def _check_arguments(host, port, timeout):
    """Reject impossible arguments, which would be a bug in the caller."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be non-empty text.")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not 1 <= port <= 65535:
        raise ValueError("port must be a whole number from 1 to 65535.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or timeout <= 0:
        raise ValueError("timeout must be a number above 0.")


def _resolve(host, port):
    """Return the IP addresses of host, in the order the system gives.

    An IP address needs no lookup and is returned as it is.
    """
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    addresses = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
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


def _connect(addresses, port, timeout):
    """Open one TCP connection to the first resolved address.

    The SRS permits one separate TLS connection and no retry. The
    addresses were already checked above, so no second DNS lookup occurs.
    """
    if not addresses:
        raise OSError("The host did not resolve to any addresses.")
    return socket.create_connection((addresses[0], port), timeout=timeout)


def _handshake(host, port, addresses, timeout):
    """Do the one TLS handshake and read the protocol and certificate.

    ssl.create_default_context() verifies the certificate and the host
    name and uses Python's safe defaults (TLS 1.2 or later). Nothing in
    this function relaxes that. No HTTP request is sent.
    """
    context = ssl.create_default_context()
    raw_socket = _connect(addresses, port, timeout)
    with raw_socket:
        # server_hostname is used for SNI and for the host name check.
        with context.wrap_socket(raw_socket,
                                 server_hostname=host) as tls_socket:
            protocol = tls_socket.version()
            certificate = tls_socket.getpeercert() or {}

    return TlsRecord(
        host=host,
        port=port,
        outcome=OUTCOME_VERIFIED,
        message=f"The certificate of {host} was verified "
                f"({protocol or 'unknown TLS version'}).",
        protocol=protocol,
        subject=_format_name(certificate.get("subject")),
        issuer=_format_name(certificate.get("issuer")),
        host_names=_host_names(certificate),
        expires_at=_expiry(certificate.get("notAfter")),
    )


def _verify_failed(host, port, error):
    """Build the record for a certificate that could not be verified."""
    reason = map_verify_message(
        getattr(error, "verify_message", None) or str(error))
    if reason not in VERIFY_REASONS:
        reason = "other"
    return TlsRecord(
        host=host,
        port=port,
        outcome=OUTCOME_VERIFY_FAILED,
        message=f"The certificate of {host} could not be verified "
                f"({reason.replace('_', ' ')}).",
        verify_reason=reason,
    )


def _failed(host, port, kind, message):
    """Build the record for a failure that is not a verification error."""
    return TlsRecord(host=host, port=port,
                     outcome=OUTCOME_CONNECTION_FAILED, message=message,
                     error_kind=kind)


def _format_name(name):
    """Turn a certificate name from getpeercert() into text.

    Example: ((("commonName", "localhost"),),) gives "CN=localhost".
    Returns None when the name is missing or empty.
    """
    parts = []
    for group in name or ():
        for key, value in group:
            parts.append(f"{NAME_LABELS.get(key, key)}={value}")
    return ", ".join(parts) or None


def _host_names(certificate):
    """Return the DNS names and IP addresses the certificate covers."""
    names = []
    for kind, value in certificate.get("subjectAltName", ()):
        value = value.strip()
        if kind in ("DNS", "IP Address") and value not in names:
            names.append(value)
    return names


def _expiry(not_after):
    """Turn a notAfter date such as "Jun  1 12:00:00 2027 GMT" into UTC.

    Returns None when the date is missing or cannot be read.
    """
    if not not_after:
        return None
    try:
        seconds = ssl.cert_time_to_seconds(not_after)
    except ValueError:
        return None
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
