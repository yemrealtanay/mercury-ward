"""Network safety guard for scanners (SSRF protection).

Every outbound request a scanner makes must go through :func:`safe_get`, which
refuses hosts that resolve to private, loopback, link-local, multicast,
reserved or otherwise non-public addresses, and re-checks every redirect hop.
This stops Mercuryward from being used to probe internal infrastructure such
as the database, Redis, or cloud metadata endpoints.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import List, Optional
from urllib.parse import urljoin, urlsplit

import requests
from django.conf import settings

from .base import ScannerRunError, ScannerValidationError

MAX_REDIRECTS = 5
REQUEST_TIMEOUT_SECONDS = 10


def _private_allowed() -> bool:
    return bool(getattr(settings, "SCAN_ALLOW_PRIVATE_TARGETS", False))


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def resolve_host(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScannerValidationError(f"Host {host!r} could not be resolved.") from exc
    return sorted({info[4][0] for info in infos})


def assert_public_host(host: Optional[str]) -> None:
    """Raise ScannerValidationError unless ``host`` only resolves to public IPs."""
    if not host:
        raise ScannerValidationError("Target has no host to scan.")
    if _private_allowed():
        return
    host = host.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal"):
        raise ScannerValidationError("Internal hostnames cannot be scanned.")
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = resolve_host(host)
    blocked = [addr for addr in addresses if not is_public_ip(addr)]
    if blocked:
        raise ScannerValidationError(
            "Target resolves to a private or non-public address and cannot be scanned."
        )


def assert_public_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise ScannerValidationError("Only http:// and https:// targets are supported.")
    assert_public_host(parts.hostname)


def safe_get(url: str, *, timeout: int = REQUEST_TIMEOUT_SECONDS) -> requests.Response:
    """GET ``url`` following redirects manually, checking every hop."""
    user_agent = getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1")
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        assert_public_url(current)
        try:
            response = requests.get(
                current,
                timeout=timeout,
                allow_redirects=False,
                headers={"User-Agent": user_agent},
            )
        except requests.RequestException as exc:
            raise ScannerRunError(f"HTTP request to {current} failed: {exc}") from exc
        if response.is_redirect and response.headers.get("location"):
            next_url = urljoin(current, response.headers["location"])
            response.close()
            current = next_url
            continue
        return response
    raise ScannerRunError(f"Too many redirects (more than {MAX_REDIRECTS}).")
