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
"""

from __future__ import annotations

from django.conf import settings

from .models import DomainVerification, Target, normalize_hostname


class ScanNotAllowed(Exception):
    """Raised when policy forbids running a scanner against a target."""


def target_hostname(target) -> str:
    """Hostname that ownership is checked against, or ``""`` if not applicable."""
    kind = getattr(target, "kind", "")
    if kind not in (Target.Kind.DOMAIN, Target.Kind.URL):
        return ""
    return normalize_hostname(getattr(target, "value", ""))


def assert_scan_allowed(scanner, target, user=None, *, recheck_dns: bool = False) -> None:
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
