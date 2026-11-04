"""Scan policy: the single place that decides whether a scan may run.

Hard rule: no active scanning of a domain without verified ownership. Both the
API (before queueing) and the worker (right before running) call
:func:`assert_scan_allowed`, so the rule holds even if a scan row is created
some other way (admin, shell, a future CLI).
"""

from __future__ import annotations

from django.conf import settings


class ScanNotAllowed(Exception):
    """Raised when policy forbids running a scanner against a target."""


def assert_scan_allowed(scanner, target) -> None:
    if not getattr(scanner, "is_active", False):
        return  # passive checks are allowed on any public target
    if not getattr(settings, "ACTIVE_SCANS_ENABLED", False):
        raise ScanNotAllowed(
            "Active scanning is disabled on this deployment (ACTIVE_SCANS_ENABLED=false)."
        )
    if not getattr(target, "is_verified", False):
        raise ScanNotAllowed(
            "Active scanning requires verified ownership of the target."
        )
