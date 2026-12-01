"""Which hostnames the public form accepts.

Stricter than the logged-in web interface: the public form has no lab
exception. Every name must have at least two labels, must not be an IP
address or an internal name, and must resolve to public addresses only,
**even when** ``SCAN_ALLOW_PRIVATE_TARGETS`` is on (local lab), so a lab
target such as ``juice-shop`` can never be checked through this form.
"""

from __future__ import annotations

import ipaddress
import re

from apps.scans.models import normalize_hostname
from scanners import netguard
from scanners.base import ScannerValidationError

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_INTERNAL_SUFFIXES = (".localhost", ".internal", ".local", ".lan", ".home.arpa", ".test",
                      ".invalid", ".example", ".onion")

MSG_EMPTY = "Please enter a website address such as example.co.uk."
MSG_SHAPE = ("That does not look like a website address. Use letters, digits, hyphens and "
             "dots only, for example example.co.uk.")
MSG_IP = "Please enter a domain name, not an IP address."
MSG_NOT_PUBLIC = ("We could not find a public website at {host}. Check the spelling and "
                  "try again.")


class HostnameRefused(ValueError):
    """The message is plain English and safe to show."""


def clean_public_hostname(value: str) -> str:
    """Normalised public hostname, or :class:`HostnameRefused`."""
    host = normalize_hostname(value)
    if not host:
        raise HostnameRefused(MSG_SHAPE if (value or "").strip() else MSG_EMPTY)
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise HostnameRefused(MSG_IP)
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
        raise HostnameRefused(MSG_SHAPE)
    if host == "localhost" or host.endswith(_INTERNAL_SUFFIXES):
        raise HostnameRefused(MSG_NOT_PUBLIC.format(host=host))
    try:
        addresses = netguard.public_addresses(host)
    except (ScannerValidationError, OSError, UnicodeError, ValueError):
        raise HostnameRefused(MSG_NOT_PUBLIC.format(host=host)) from None
    # public_addresses() skips this check when SCAN_ALLOW_PRIVATE_TARGETS is
    # on (local lab); the public form never allows internal addresses.
    if not addresses or not all(netguard.is_public_ip(a) for a in addresses):
        raise HostnameRefused(MSG_NOT_PUBLIC.format(host=host))
    return host
