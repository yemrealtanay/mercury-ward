"""Scan policy: the single place that decides whether a scan may run.

Hard rule: no active scanning of a host without verified ownership. Both the
API (before queueing) and the worker (right before running) call
:func:`assert_scan_allowed`, so the rule holds even if a scan row is created
some other way (admin, shell, a future CLI).

Ownership is per USER + EXACT hostname (``DomainVerification``): a verified
``example.com`` does not cover ``shop.example.com`` or the other way round,
and one user's verification never covers another user. With
``recheck_dns=True`` (API and worker) the TXT record is looked up again just
before the scan: a missing or changed record revokes the verification, and a
DNS error blocks the scan while leaving the verification in place.

Local lab only: hostnames in ``settings.LAB_TARGETS`` (e.g. ``juice-shop``)
count as verified for any logged-in user, but only while
SCAN_ALLOW_PRIVATE_TARGETS is on, only for single-label names, and (with
``recheck_dns``) only if they resolve to internal addresses.

Browser scanners (``uses_browser``) are refused while ``BROWSER_SCANS`` is
``"off"`` (the browser-free image on Railway), with a plain reason.
"""

from __future__ import annotations

import re

from django.conf import settings

from .models import DomainVerification, Target, normalize_hostname


class ScanNotAllowed(Exception):
    """Raised when policy forbids running a scanner against a target."""


#: Shown when a browser scanner is refused because BROWSER_SCANS is "off".
BROWSER_SCANS_OFF_REASON = (
    "This check loads the website in our test browser, which this service does not "
    "run at the moment."
)


def browser_scans_mode() -> str:
    """``"local"``, ``"remote"`` or ``"off"`` (settings.BROWSER_SCANS)."""
    return str(getattr(settings, "BROWSER_SCANS", "local") or "local").strip().lower()


def browser_scans_available() -> bool:
    """True when the browser scanners can run on this deployment."""
    return browser_scans_mode() != "off"


def uses_browser(scanner) -> bool:
    """True only for a scanner (class or instance) that sets ``uses_browser = True``.

    Compared with ``is True`` so that anything else (a test double, a string)
    never counts as a browser scanner.
    """
    return getattr(scanner, "uses_browser", False) is True


def scanner_available(scanner) -> bool:
    """False for a browser scanner (class or instance) while BROWSER_SCANS is off."""
    return not uses_browser(scanner) or browser_scans_available()


def target_hostname(target) -> str:
    """Hostname that ownership is checked against, or ``""`` if not applicable."""
    kind = getattr(target, "kind", "")
    if kind not in (Target.Kind.DOMAIN, Target.Kind.URL):
        return ""
    return normalize_hostname(getattr(target, "value", ""))


#: A lab target is a single DNS label ("juice-shop"): never a public domain.
_LAB_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def lab_target_hostnames() -> frozenset:
    """Hostnames treated as verified for the local lab (see settings.LAB_TARGETS).

    Empty unless SCAN_ALLOW_PRIVATE_TARGETS is on; entries that are not a
    single DNS label are ignored (fail closed).
    """
    if not getattr(settings, "SCAN_ALLOW_PRIVATE_TARGETS", False):
        return frozenset()
    names = getattr(settings, "LAB_TARGETS", ()) or ()
    if isinstance(names, str):
        names = names.split(",")
    return frozenset(
        name for name in (str(n).strip().lower() for n in names) if _LAB_NAME_RE.match(name)
    )


def _assert_lab_target_internal(hostname: str, *, recheck_dns: bool) -> None:
    """A lab target must resolve to internal addresses only (the compose network)."""
    if not recheck_dns:
        return
    from scanners import netguard
    from scanners.base import ScannerValidationError

    try:
        addresses = netguard.resolve_host(hostname)
    except ScannerValidationError as exc:
        raise ScanNotAllowed(f"Lab target {hostname} could not be resolved.") from exc
    if not addresses or any(netguard.is_public_ip(addr) for addr in addresses):
        raise ScanNotAllowed(
            f"Lab target {hostname} resolves to a public address; lab targets must "
            "be local containers."
        )


def assert_scan_allowed(scanner, target, user=None, *, recheck_dns: bool = False) -> None:
    if not scanner_available(scanner):
        raise ScanNotAllowed(BROWSER_SCANS_OFF_REASON)
    if not getattr(scanner, "is_active", False):
        return  # passive checks are allowed on any public target
    if not getattr(settings, "ACTIVE_SCANS_ENABLED", False):
        raise ScanNotAllowed(
            "Active scanning is disabled on this deployment (ACTIVE_SCANS_ENABLED=false)."
        )
    if user is None or not getattr(user, "is_authenticated", False):
        raise ScanNotAllowed("Active scanning requires a logged-in user with verified ownership.")
    hostname = target_hostname(target)
    if not hostname:
        raise ScanNotAllowed(
            "Active scanning requires a domain or URL target with verified ownership."
        )
    if hostname in lab_target_hostnames():
        _assert_lab_target_internal(hostname, recheck_dns=recheck_dns)
        return
    row = (
        DomainVerification.objects.select_related("user")
        .filter(user=user, hostname=hostname, verified_at__isnull=False)
        .first()
    )
    if row is None:
        raise ScanNotAllowed(
            f"Active scanning requires verified ownership of {hostname} by your account "
            "(each hostname is verified separately; subdomains are not covered)."
        )
    if recheck_dns:
        from .verification import DNS_ERROR, NOT_PUBLIC, check

        result = check(row)
        if result.ok:
            return
        if result.reason == NOT_PUBLIC:
            raise ScanNotAllowed(
                f"{hostname} does not resolve to a public address; internal hosts "
                "cannot be verified or actively scanned."
            )
        if result.reason == DNS_ERROR:
            raise ScanNotAllowed(
                f"Could not re-check the ownership record for {hostname} (DNS error); "
                "the scan was not started. Try again later."
            )
        raise ScanNotAllowed(
            f"Ownership verification for {hostname} was revoked: the TXT record is "
            f"missing or no longer matches ({result.reason}). Verify the domain again."
        )
