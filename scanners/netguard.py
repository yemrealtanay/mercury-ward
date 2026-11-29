"""Network safety guard for scanners (SSRF protection).

Every outbound HTTP request a scanner makes must go through :func:`safe_get`.

* The hostname is resolved **once**; every resolved address must be public
  (not private, loopback, link-local, multicast, reserved or cloud-metadata).
* The connection is then made **to that exact IP** (``Host`` header and TLS
  SNI / certificate check still use the hostname). There is no second DNS
  lookup, so a DNS-rebinding answer (public first, internal second) cannot
  redirect the request to internal infrastructure.
* Redirects are followed manually and every hop goes through the same check.
  Callers passing ``same_host_only=True`` never follow a redirect to a
  different host. Active scanners run inside :func:`active_scan_scope`, which
  limits every request, redirect and raw-socket lookup to the verified target
  host: ownership is verified per exact hostname.
* Only ports 80 and 443 are allowed, so the scanner cannot be used to probe
  other services (SSH, databases, ...) on third-party hosts.
* The response body is streamed and capped (``max_bytes``) and the whole
  request has a wall-clock deadline, so a slow or huge response cannot tie up
  a worker.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3
from django.conf import settings

from .base import ScannerRunError, ScannerValidationError

MAX_REDIRECTS = 5
REQUEST_TIMEOUT_SECONDS = 10
DEFAULT_MAX_BYTES = 1_000_000
ALLOWED_PORTS = {"http": 80, "https": 443}
_CHUNK = 64 * 1024


def _private_allowed() -> bool:
    return bool(getattr(settings, "SCAN_ALLOW_PRIVATE_TARGETS", False))


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) is judged by its IPv4 address.
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_global and not ip.is_multicast


def resolve_host(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScannerValidationError(f"Host {host!r} could not be resolved.") from exc
    return sorted({info[4][0] for info in infos})


def _normalise_host(host: Optional[str]) -> str:
    if not host:
        raise ScannerValidationError("Target has no host to scan.")
    return host.strip("[]").rstrip(".").lower()


def public_addresses(host: Optional[str]) -> List[str]:
    """Resolve ``host`` once and return its addresses, all checked public.

    Raises ScannerValidationError for internal names, unresolvable names and
    names with ANY non-public address. With SCAN_ALLOW_PRIVATE_TARGETS (local
    lab only) the addresses are returned unchecked.

    Inside :func:`active_scan_scope` any host other than the verified one
    raises ScannerRunError before DNS is queried.
    """
    host = _normalise_host(host)
    _check_scope_host(host)  # active scans: only the verified host, before any DNS
    addresses = _resolve_public(host)
    scope = _ACTIVE_SCOPE.get()
    if scope is not None:
        scope.addresses.update(addresses)
    return addresses


def _resolve_public(host: str) -> List[str]:
    if not _private_allowed():
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal"):
            raise ScannerValidationError("Internal hostnames cannot be scanned.")
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = resolve_host(host)
    if not addresses:
        raise ScannerValidationError(f"Host {host!r} could not be resolved.")
    if _private_allowed():
        return addresses
    if any(not is_public_ip(addr) for addr in addresses):
        raise ScannerValidationError(
            "Target resolves to a private or non-public address and cannot be scanned."
        )
    return addresses


def connect_order(addresses: List[str]) -> List[str]:
    """IPv4 first, then IPv6, keeping resolver order within each family.

    Many hosts (Docker, some networks) have no IPv6 route; trying IPv4 first
    avoids "network unreachable" when a name has both.

    Inside :func:`active_scan_scope` only addresses that
    :func:`public_addresses` returned for the verified host are accepted.
    """
    scope = _ACTIVE_SCOPE.get()
    if scope is not None:
        stray = [addr for addr in addresses if addr not in scope.addresses]
        if stray:
            raise ScannerRunError(
                f"Active scan is limited to the verified host {scope.host or '(none)'}; "
                f"address {stray[0]} was not resolved for it."
            )

    def family(addr: str) -> int:
        try:
            return 0 if ipaddress.ip_address(addr).version == 4 else 1
        except ValueError:
            return 2
    return sorted(addresses, key=family)


def assert_public_host(host: Optional[str]) -> None:
    """Raise ScannerValidationError unless ``host`` only resolves to public IPs."""
    public_addresses(host)


def check_url(url: str) -> Tuple[str, str, int, str]:
    """Validate scheme and port. Returns (scheme, host, port, path_with_query)."""
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_PORTS:
        raise ScannerValidationError("Only http:// and https:// targets are supported.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScannerValidationError("Invalid port in target URL.") from exc
    default_port = ALLOWED_PORTS[parts.scheme]
    if port is not None and port != default_port:
        raise ScannerValidationError(
            f"Only the default port ({default_port}) can be scanned; got {port}."
        )
    host = _normalise_host(parts.hostname)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme, host, default_port, path


def assert_public_url(url: str) -> None:
    _scheme, host, _port, _path = check_url(url)
    assert_public_host(host)


@dataclass
class SafeResponse:
    """What a scanner gets back from :func:`safe_get` (body already read)."""

    url: str
    status_code: int
    headers: Mapping[str, str]
    content: bytes = b""
    ip: str = ""
    truncated: bool = False
    history: List[str] = field(default_factory=list)
    #: Every header line in order, duplicates kept (several ``Set-Cookie``
    #: lines collapse to the last one in ``headers``). Read-only extra.
    header_items: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308) and "location" in {
            k.lower() for k in self.headers
        }

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))

    def close(self) -> None:  # kept for call sites written against requests
        return None


def _open(scheme: str, ip: str, host: str, port: int, path: str, *,
          timeout: float, user_agent: str):
    """Open one HTTP(S) request to ``ip`` while presenting ``host``.

    Kept separate so tests can replace the network layer.
    """
    host_header = host if port == ALLOWED_PORTS[scheme] else f"{host}:{port}"
    headers = {"Host": host_header, "User-Agent": user_agent, "Accept": "*/*"}
    ut = urllib3.Timeout(connect=min(5.0, timeout), read=timeout)
    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            ip, port, timeout=ut, retries=False,
            cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(),
            server_hostname=host, assert_hostname=host,
        )
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, timeout=ut, retries=False)
    return pool, pool.urlopen(
        "GET", path, headers=headers, redirect=False,
        preload_content=False, retries=False,
    )


def _read_capped(response, max_bytes: int, deadline: float) -> Tuple[bytes, bool]:
    """Read at most ``max_bytes + 1`` bytes (the extra byte detects truncation).

    Never asks the socket for more than that, so a small cap really reads only
    a few KB, and a server error after the cap (e.g. a wrong Content-Length)
    cannot fail a request whose first bytes are all we need.
    """
    body = bytearray()
    if max_bytes <= 0:
        return b"", False
    while True:
        if time.monotonic() > deadline:
            raise ScannerRunError("Response took too long (deadline exceeded).")
        chunk = response.read(min(_CHUNK, max_bytes + 1 - len(body)))
        if not chunk:
            return bytes(body), False
        body.extend(chunk)
        if len(body) > max_bytes:
            return bytes(body[:max_bytes]), True


@dataclass
class _ActiveScope:
    #: Normalised hostname of the verified scan target ("" = no host: every
    #: network access is refused).
    host: str
    #: Addresses ``public_addresses`` returned for ``host`` inside this scope;
    #: the only ones ``connect_order`` accepts (raw-socket scanners).
    addresses: set = field(default_factory=set)


#: Set while an active scanner's ``run()`` is executing (by
#: :func:`active_scan_scope`, which ``BaseScanner`` wraps around every active
#: scanner's ``run``). Inside it every request, redirect and raw-socket
#: address lookup is limited to the scan target's exact hostname.
_ACTIVE_SCOPE: ContextVar[Optional[_ActiveScope]] = ContextVar(
    "mercuryward_active_scan_scope", default=None
)


@contextmanager
def active_scan_scope(host: Optional[str]) -> Iterator[None]:
    """Limit the enclosed code to the verified target ``host``.

    Inside the scope :func:`safe_get` (first request and every redirect),
    :func:`public_addresses` and :func:`connect_order` refuse any other host,
    subdomains included, with ``ScannerRunError`` before anything is resolved
    or contacted. An empty ``host`` refuses all network access (fail closed).
    """
    try:
        allowed = _normalise_host(host) if host else ""
    except ScannerValidationError:
        allowed = ""
    token = _ACTIVE_SCOPE.set(_ActiveScope(host=allowed))
    try:
        yield
    finally:
        _ACTIVE_SCOPE.reset(token)


def in_active_scan_scope() -> bool:
    return _ACTIVE_SCOPE.get() is not None


def active_scan_host() -> Optional[str]:
    """The host the current active scan is limited to, or None outside a scope."""
    scope = _ACTIVE_SCOPE.get()
    return None if scope is None else scope.host


def _check_scope_host(host: str) -> None:
    scope = _ACTIVE_SCOPE.get()
    if scope is not None and host != scope.host:
        raise ScannerRunError(
            f"Active scan is limited to the verified host {scope.host or '(none)'}; "
            f"request to {host} refused."
        )


def safe_get(url: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS,
             max_bytes: int = DEFAULT_MAX_BYTES,
             total_seconds: Optional[float] = None,
             follow_redirects: bool = True,
             same_host_only: Optional[bool] = None) -> SafeResponse:
    """GET ``url`` with DNS pinning, manual redirects, a size cap and a deadline.

    ``max_bytes=0`` reads no body at all (enough for header checks).
    ``follow_redirects=False`` returns the 3xx response itself.
    ``same_host_only=True`` refuses (``ScannerRunError``) a redirect whose host
    differs from the first URL's host, before that host is resolved or
    contacted; scheme (http <-> https) and path changes on the same host are
    still followed. Subdomains count as other hosts. ``None`` (default) means
    False for passive scanners and True inside :func:`active_scan_scope`;
    passing False inside that scope raises ``ScannerRunError``. Inside that
    scope the first URL must also be on the verified host.
    """
    if in_active_scan_scope():
        if same_host_only is False:
            raise ScannerRunError(
                "Active scanners may only follow redirects on the same host "
                "(same_host_only=False is not allowed)."
            )
        same_host_only = True
    same_host_only = bool(same_host_only)
    user_agent = getattr(settings, "SCANNER_USER_AGENT", "Mercuryward/0.1")
    deadline = time.monotonic() + (total_seconds or timeout * 3)
    current = url
    history: List[str] = []
    origin_host: Optional[str] = None
    for _ in range(MAX_REDIRECTS + 1):
        scheme, host, port, path = check_url(current)
        _check_scope_host(host)  # active scans: first request and every hop
        if origin_host is None:
            origin_host = host
        elif same_host_only and host != origin_host:
            raise ScannerRunError(
                f"Redirect from {origin_host} to another host ({host}) was not "
                "followed: active scans stay on the verified host."
            )
        addresses = connect_order(public_addresses(host))
        if time.monotonic() > deadline:
            raise ScannerRunError("Request took too long (deadline exceeded).")
        pool = raw = ip = None
        errors = []
        # Every address was checked above; try them in order until one
        # connects. Only connection failures move on to the next address.
        for ip in addresses:
            try:
                pool, raw = _open(scheme, ip, host, port, path,
                                  timeout=timeout, user_agent=user_agent)
                break
            except (urllib3.exceptions.NewConnectionError,
                    urllib3.exceptions.ConnectTimeoutError) as exc:
                errors.append(f"{ip}: {exc}")
                pool = raw = None
                continue
            except (urllib3.exceptions.HTTPError, OSError) as exc:
                raise ScannerRunError(f"HTTP request to {current} failed: {exc}") from exc
        if raw is None:
            raise ScannerRunError(
                f"HTTP request to {current} failed: no address could be reached ("
                + "; ".join(errors) + ")"
            )
        try:
            status = raw.status
            header_items = [(str(k), str(v)) for k, v in raw.headers.items()]
            headers = dict(raw.headers.items())
            location = next((v for k, v in headers.items() if k.lower() == "location"), None)
            if follow_redirects and status in (301, 302, 303, 307, 308) and location:
                raw.release_conn()
                history.append(current)
                current = urljoin(current, location)
                continue
            content, truncated = _read_capped(raw, max_bytes, deadline)
            raw.release_conn()
            return SafeResponse(url=current, status_code=status, headers=headers,
                                content=content, ip=ip, truncated=truncated,
                                history=history, header_items=header_items)
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            raise ScannerRunError(f"HTTP request to {current} failed: {exc}") from exc
        finally:
            if pool is not None:
                pool.close()
    raise ScannerRunError(f"Too many redirects (more than {MAX_REDIRECTS}).")
