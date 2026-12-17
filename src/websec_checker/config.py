"""Load and check the tool's configuration file.

This module reads ``config.json`` (or the file given with ``--config``),
fills in safe defaults for anything that is missing, and refuses files
that could make a scan unsafe or unclear.

SRS references: FR-04, FR-12, FR-33, DATA-12, SAFE-01, SAFE-02,
SAFE-16, SAFE-17, ERR-03.

This module never touches the network. It only reads one local file.
"""

import copy
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# The file used when the user does not pass --config (FR-02).
DEFAULT_CONFIG_FILE = "config.json"

# Core checks are on by default; optional checks are off (DATA-12).
CORE_CHECKS = [
    "HDR-01", "HDR-02", "HDR-03", "HDR-04",
    "CK-01", "CK-02", "CK-03",
    "TLS-01", "TLS-03",
]
OPTIONAL_CHECKS = ["HDR-05", "HDR-06", "HDR-07", "TLS-02", "TLS-04"]
CONFIGURABLE_CHECKS = CORE_CHECKS + OPTIONAL_CHECKS

# These always run and cannot appear in the configuration (FR-12).
ALWAYS_ON_CHECKS = ["GEN-01", "GEN-02", "GEN-03", "CK-00"]

# Optional checks that have been written so far. Enabling an optional
# check that is not in this set is an error (DATA-12, ERR-03).
# Add a check ID here only after its code exists.
IMPLEMENTED_OPTIONAL_CHECKS = set()

SEVERITIES = ["High", "Medium", "Low", "Info"]

# Allowed timeout range in seconds (A-04).
MIN_TIMEOUT = 1
MAX_TIMEOUT = 60

# The built-in defaults: an empty allowlist means only loopback
# (localhost) targets can be scanned (SAFE-01).
DEFAULT_SETTINGS = {
    "allowlist": [],
    "timeout_seconds": 10,
    "output_dir": "reports",
    "checks": {
        **{check_id: {"enabled": True} for check_id in CORE_CHECKS},
        "HDR-05": {"enabled": False},
        "HDR-06": {"enabled": False},
        "HDR-07": {"enabled": False},
        "TLS-02": {"enabled": False},
        "TLS-04": {"enabled": False, "expiry_warning_days": 30},
    },
}

TOP_LEVEL_SETTINGS = {"allowlist", "timeout_seconds", "output_dir", "checks"}

# Extra settings each check may have, besides "enabled" and "severity".
EXTRA_CHECK_SETTINGS = {
    "HDR-05": {"accepted"},
    "TLS-04": {"expiry_warning_days"},
}

# One part of a host name: letters, digits and hyphens, 1 to 63
# characters, not starting or ending with a hyphen.
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ConfigError(Exception):
    """Raised when the configuration cannot be used.

    The message is written for the user. The command-line code should
    print it and stop with exit code 2 (ERR-03), before any network
    activity.
    """


@dataclass
class CheckSettings:
    """The settings of one configurable check."""

    enabled: bool
    severity: str | None = None  # None means "use the default severity"
    options: dict = field(default_factory=dict)


@dataclass
class Config:
    """The checked configuration that the rest of the tool uses."""

    allowlist: list
    timeout_seconds: int
    output_dir: str
    checks: dict
    source: str  # the file that was read, or "built-in defaults"
    notices: list = field(default_factory=list)

    def is_enabled(self, check_id):
        """Return True if a check should run.

        The always-on checks (GEN-01 to GEN-03, CK-00) are always True.
        """
        if check_id in ALWAYS_ON_CHECKS:
            return True
        settings = self.checks.get(check_id)
        return settings is not None and settings.enabled

    def enabled_checks(self):
        """Return the enabled configurable checks, in the SRS order.

        This is the list a report stores as ``enabled_checks`` and that
        baseline comparison uses (DATA-13, FR-28).
        """
        return [c for c in CONFIGURABLE_CHECKS if self.checks[c].enabled]


def load_config(path=None):
    """Load, check and return the configuration.

    path: the file given with --config, or None if the option was not
    used.

    - If path is None and config.json does not exist, the built-in
      defaults are used and a notice is added (ERR-03 note).
    - If path was given and the file does not exist, that is an error.
    - Any problem in the file raises ConfigError.
    """
    if path is None:
        config_path = Path(DEFAULT_CONFIG_FILE)
        if not config_path.exists():
            config = _build_config({}, "built-in defaults")
            config.notices.append(
                f"No {DEFAULT_CONFIG_FILE} found, so the built-in defaults "
                "are used: loopback targets only, core checks on, optional "
                "checks off. To change them, copy config.example.json "
                f"to {DEFAULT_CONFIG_FILE} and edit the copy."
            )
            return config
    else:
        config_path = Path(path)

    data = _read_json_file(config_path)
    return _build_config(data, str(config_path))


def _read_json_file(config_path):
    """Read the file and return its JSON object as a dictionary."""
    if not config_path.is_file():
        raise ConfigError(
            f"Configuration file '{config_path}' was not found. Check the "
            "path given with --config."
        )
    try:
        # "utf-8-sig" also accepts files saved by Windows Notepad with a
        # byte-order mark at the start.
        text = config_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(
            f"Configuration file '{config_path}' could not be read "
            f"({error.__class__.__name__}). Save it as a UTF-8 text file."
        ) from None

    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as error:
        raise ConfigError(
            f"Configuration file '{config_path}' is not valid JSON: "
            f"{error.msg} at line {error.lineno}, column {error.colno}."
        ) from None
    except ConfigError as error:
        raise ConfigError(
            f"Configuration file '{config_path}': {error}"
        ) from None

    if not isinstance(data, dict):
        raise ConfigError(
            f"Configuration file '{config_path}' must contain one JSON "
            "object, starting with { and ending with }."
        )
    return data


def _reject_duplicate_keys(pairs):
    """Refuse a JSON object that names the same setting twice.

    Normal JSON reading silently keeps the last copy, which could hide a
    mistake such as two "allowlist" entries.
    """
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f'the setting "{key}" appears more than once.')
        result[key] = value
    return result


def _build_config(data, source):
    """Combine the file's settings with the defaults and check them all."""
    unknown = sorted(set(data) - TOP_LEVEL_SETTINGS)
    if unknown:
        raise ConfigError(
            f"{source}: unknown setting(s) {', '.join(unknown)}. Allowed "
            f"settings are: {', '.join(sorted(TOP_LEVEL_SETTINGS))}."
        )

    # Start from a copy of the defaults so they are never changed.
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    for key in ("allowlist", "timeout_seconds", "output_dir"):
        if key in data:
            settings[key] = data[key]

    return Config(
        allowlist=_check_allowlist(settings["allowlist"], source),
        timeout_seconds=_check_timeout(settings["timeout_seconds"], source),
        output_dir=_check_output_dir(settings["output_dir"], source),
        checks=_check_checks(data.get("checks", {}), source),
        source=source,
    )


def _check_allowlist(entries, source):
    """Check every allowlist entry and return the normalized list."""
    if not isinstance(entries, list):
        raise ConfigError(
            f'{source}: "allowlist" must be a list, for example '
            '["lab-server.local"]. Use [] for loopback targets only.'
        )
    normalized = []
    for entry in entries:
        host = normalize_allowlist_entry(entry, source)
        if host not in normalized:  # ignore repeated entries
            normalized.append(host)
    return normalized


def normalize_allowlist_entry(entry, source="configuration"):
    """Return one allowlist entry in standard form, or raise ConfigError.

    Follows SAFE-02 and SAFE-17: exact host names or IP addresses only,
    lower case, no trailing dot, no IPv6 brackets, IPv4-mapped IPv6
    written as plain IPv4. Wildcards, ranges, URLs, ports and unusual
    number forms such as 127.1 are refused.
    """
    if not isinstance(entry, str) or not entry.strip():
        raise ConfigError(
            f"{source}: allowlist entries must be non-empty text."
        )
    host = entry.strip().lower()

    if "*" in host:
        raise ConfigError(
            f"{source}: allowlist entry '{entry}' contains a wildcard. "
            "Wildcards are not allowed; list each host exactly (SAFE-02)."
        )
    if "/" in host:
        raise ConfigError(
            f"{source}: allowlist entry '{entry}' looks like a network range "
            "or a URL. Write only the exact host name or IP address."
        )

    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host.endswith("."):
        host = host[:-1]

    ip_text = _normalize_ip(host)
    if ip_text is not None:
        return ip_text
    return _check_host_name(host, entry, source)


def _normalize_ip(host):
    """Return the host as a standard IP address string, or None.

    None means the text is not an IP address in standard form.
    Python refuses forms such as 0177.0.0.1 here, so they are checked
    again as host names and refused there.
    """
    if "%" in host:  # IPv6 zone IDs such as fe80::1%eth0
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _check_host_name(host, entry, source):
    """Check that host is an ordinary DNS host name and return it."""
    if ":" in host or "%" in host:
        raise ConfigError(
            f"{source}: allowlist entry '{entry}' is not a valid host name "
            "or IP address. Ports and IPv6 zone IDs (%...) are not allowed."
        )
    labels = host.split(".")
    last = labels[-1]
    if last.isdigit() or last.startswith("0x"):
        raise ConfigError(
            f"{source}: allowlist entry '{entry}' is an IP address in a "
            "non-standard form. Use dotted-decimal form such as 192.168.1.10 "
            "(SAFE-17)."
        )
    if len(host) > 253 or not all(HOST_LABEL.match(label) for label in labels):
        raise ConfigError(
            f"{source}: allowlist entry '{entry}' is not a valid host name. "
            "Use letters, digits, hyphens and dots only, such as "
            "lab-server.local."
        )
    return host


def _check_timeout(value, source):
    """Check the timeout: a whole number of seconds from 1 to 60 (A-04)."""
    # bool is a kind of int in Python, so True must be refused separately.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(
            f'{source}: "timeout_seconds" must be a whole number, such as 10.'
        )
    if not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
        raise ConfigError(
            f'{source}: "timeout_seconds" must be from {MIN_TIMEOUT} to '
            f"{MAX_TIMEOUT}; it is {value}."
        )
    return value


def _check_output_dir(value, source):
    """Check that the output folder setting is non-empty text.

    Whether the folder can really be written is checked later, before
    the scan starts (ERR-10).
    """
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(
            f'{source}: "output_dir" must be a folder name, such as "reports".'
        )
    return value.strip()


def _check_checks(file_checks, source):
    """Combine the file's "checks" section with the defaults."""
    if not isinstance(file_checks, dict):
        raise ConfigError(f'{source}: "checks" must be a JSON object.')

    for check_id in file_checks:
        if check_id in ALWAYS_ON_CHECKS:
            raise ConfigError(
                f"{source}: {check_id} always runs and cannot be set in the "
                "configuration (FR-12)."
            )
        if check_id not in CONFIGURABLE_CHECKS:
            raise ConfigError(
                f"{source}: unknown check '{check_id}'. Known checks are: "
                f"{', '.join(CONFIGURABLE_CHECKS)}."
            )

    result = {}
    for check_id in CONFIGURABLE_CHECKS:
        settings = dict(DEFAULT_SETTINGS["checks"][check_id])
        given = file_checks.get(check_id, {})
        if not isinstance(given, dict):
            raise ConfigError(
                f'{source}: {check_id} must be an object such as '
                '{"enabled": true}.'
            )
        settings.update(given)
        result[check_id] = _check_one(check_id, settings, source)
    return result


def _check_one(check_id, settings, source):
    """Check the settings of one check and return a CheckSettings."""
    extra = EXTRA_CHECK_SETTINGS.get(check_id, set())
    allowed = {"enabled", "severity"} | extra
    unknown = sorted(set(settings) - allowed)
    if unknown:
        raise ConfigError(
            f"{source}: unknown setting(s) {', '.join(unknown)} for "
            f"{check_id}. Allowed: {', '.join(sorted(allowed))}."
        )

    enabled = settings["enabled"]
    if not isinstance(enabled, bool):
        raise ConfigError(
            f'{source}: "enabled" for {check_id} must be true or false.'
        )
    if (enabled and check_id in OPTIONAL_CHECKS
            and check_id not in IMPLEMENTED_OPTIONAL_CHECKS):
        raise ConfigError(
            f"{source}: optional check {check_id} is enabled, but it has not "
            'been implemented yet. Set its "enabled" to false.'
        )

    severity = settings.get("severity")
    if severity is not None and severity not in SEVERITIES:
        raise ConfigError(
            f'{source}: "severity" for {check_id} must be one of '
            f"{', '.join(SEVERITIES)}."
        )

    options = {
        key: value for key, value in settings.items()
        if key not in ("enabled", "severity")
    }
    _check_options(check_id, options, source)
    return CheckSettings(enabled=enabled, severity=severity, options=options)


def _check_options(check_id, options, source):
    """Check the extra settings of HDR-05 and TLS-04."""
    if "accepted" in options:
        accepted = options["accepted"]
        if (not isinstance(accepted, list) or not accepted
                or not all(isinstance(v, str) and v for v in accepted)):
            raise ConfigError(
                f'{source}: "accepted" for {check_id} must be a non-empty '
                'list of text values, such as ["no-referrer"].'
            )
    if "expiry_warning_days" in options:
        days = options["expiry_warning_days"]
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise ConfigError(
                f'{source}: "expiry_warning_days" for {check_id} must be a '
                "whole number of at least 1."
            )
