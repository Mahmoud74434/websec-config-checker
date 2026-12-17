"""Validate target URLs and enforce the scan allowlist before network use."""

from dataclasses import dataclass
import ipaddress
from urllib.parse import urlsplit, urlunsplit

from .config import Config, ConfigError, normalize_allowlist_entry


class TargetError(ValueError):
    """Raised when a target URL is invalid or is not authorized."""


@dataclass(frozen=True)
class ValidatedTarget:
    """A URL that passed format and allowlist checks."""

    original_url: str
    normalized_url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    is_loopback_ip: bool
    is_localhost_name: bool


def validate_target_url(url: str, config: Config) -> ValidatedTarget:
    """Validate one URL and refuse it unless it is loopback or allowlisted.

    This function does no DNS lookup and no network activity. Call it before
    any operation that could contact the target. A later network layer must
    verify that the name ``localhost`` resolves only to loopback addresses.
    """
    if not isinstance(url, str) or not url.strip():
        raise TargetError("Enter a target URL, such as http://localhost:3000/.")
    if url != url.strip() or any(char.isspace() for char in url):
        raise TargetError("The URL contains spaces. Remove them or encode them in the URL.")

    try:
        parsed = urlsplit(url)
    except ValueError:
        raise TargetError("The URL could not be parsed. Check its brackets and format.") from None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise TargetError("Only http:// and https:// URLs are allowed.")
    if not parsed.netloc or not parsed.hostname:
        raise TargetError("The URL must include a host, such as http://localhost:3000/.")
    if parsed.username is not None or parsed.password is not None:
        raise TargetError("URLs containing a username or password are not allowed.")

    raw_host = parsed.hostname
    try:
        host = normalize_allowlist_entry(raw_host, "target URL")
    except ConfigError as error:
        raise TargetError(str(error)) from None

    try:
        port = parsed.port
    except ValueError:
        raise TargetError("The URL has an invalid port. Use a port from 1 to 65535.") from None
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise TargetError("The URL port must be from 1 to 65535.")

    try:
        address = ipaddress.ip_address(host)
        is_loopback_ip = address.is_loopback
    except ValueError:
        is_loopback_ip = False
    is_localhost_name = host == "localhost"

    if not (is_loopback_ip or is_localhost_name or host in config.allowlist):
        raise TargetError(
            f"Target host '{host}' is not localhost or on the allowlist. "
            "Only scan a system you own or have permission to test."
        )

    path = parsed.path or "/"
    display_host = f"[{host}]" if ":" in host else host
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = display_host if default_port else f"{display_host}:{port}"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))

    return ValidatedTarget(
        original_url=url,
        normalized_url=normalized_url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=parsed.query,
        is_loopback_ip=is_loopback_ip,
        is_localhost_name=is_localhost_name,
    )