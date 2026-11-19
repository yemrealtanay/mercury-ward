"""Celery tasks that execute scans.

The worker process is the only place where scanners actually run: the API
creates a ``Scan`` row in ``queued`` state and hands the primary key to Celery.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from scanners import ScannerValidationError
from scanners.registry import scanners

from .models import AuditLog, DiscoveredAsset, Finding, Scan
from .policy import ScanNotAllowed, assert_scan_allowed

logger = logging.getLogger(__name__)

#: Keep tracebacks readable in the DB/admin without storing megabytes.
MAX_ERROR_LENGTH = 4000


def _truncate(text: str, limit: int = MAX_ERROR_LENGTH) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def _fail(scan: Scan, message: str) -> None:
    """Mark ``scan`` failed with ``message`` and a finished timestamp."""
    scan.status = Scan.Status.FAILED
    scan.error = _truncate(message)
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "error", "finished_at"])
    AuditLog.record(AuditLog.Event.SCAN_FAILED, scan=scan, detail=scan.error)


def _scan_user(scan: Scan):
    """The account the scan runs for: ``Scan.user`` once S1-10 adds it,
    otherwise the user named in ``requested_by``; ``None`` if unknown."""
    user = getattr(scan, "user", None)
    if user is not None:
        return user
    if not scan.requested_by:
        return None
    User = get_user_model()
    return User.objects.filter(**{User.USERNAME_FIELD: scan.requested_by}).first()


@shared_task
def run_scan(scan_id: str) -> dict:
    """Execute one scan and persist its findings.

    Returns a small dict describing the outcome, which is handy both from
    Celery's result backend and from tests running in eager mode.
    """
    try:
        scan = Scan.objects.select_related("target").get(pk=scan_id)
    except (Scan.DoesNotExist, ValidationError, ValueError, TypeError):
        logger.warning("run_scan: scan %s does not exist", scan_id)
        return {"scan_id": str(scan_id), "status": "missing"}

    scan.status = Scan.Status.RUNNING
    scan.started_at = timezone.now()
    scan.finished_at = None
    scan.error = ""
    scan.save(update_fields=["status", "started_at", "finished_at", "error"])
    AuditLog.record(AuditLog.Event.SCAN_STARTED, scan=scan)

    try:
        try:
            scanner_cls = scanners.get(scan.scanner)
        except KeyError:
            raise ValueError(
                f"Unknown scanner {scan.scanner!r}. "
                f"Registered scanners: {', '.join(scanners.slugs()) or 'none'}."
            ) from None

        scanner = scanner_cls()
        # Re-check policy in the worker: never trust that the API did it.
        # For active scanners this also re-checks the ownership TXT record.
        try:
            assert_scan_allowed(scanner, scan.target, _scan_user(scan), recheck_dns=True)
        except ScanNotAllowed as exc:
            AuditLog.record(AuditLog.Event.SCAN_REJECTED, scan=scan, detail=str(exc))
            raise
        try:
            scanner.validate(scan.target)
        except ScannerValidationError as exc:
            raise ValueError(f"Target rejected by scanner: {exc}") from exc

        result = scanner.run(scan.target, scan=scan)

        with transaction.atomic():
            Finding.objects.bulk_create(
                [
                    Finding(
                        scan=scan,
                        severity=finding.severity,
                        title=finding.title,
                        code=finding.code,
                        description=finding.description,
                        location=finding.location,
                        evidence=finding.evidence,
                    )
                    for finding in result.findings
                ]
            )
            # Persist discovered assets in the same transaction as findings.
            assets = getattr(result, "assets", None) or []
            if assets:
                DiscoveredAsset.objects.bulk_create(
                    [
                        DiscoveredAsset(
                            scan=scan,
                            hostname=str(asset.get("hostname"))[:1024],
                            ip_addresses=list(asset.get("ip_addresses") or []),
                            is_public=bool(asset.get("is_public")),
                            source=str(asset.get("source") or "crt.sh")[:64],
                        )
                        for asset in assets
                        if asset.get("hostname")
                    ],
                    ignore_conflicts=True,
                )
            scan.status = Scan.Status.SUCCEEDED
            scan.finished_at = timezone.now()
            scan.error = ""
            scan.coverage = result.coverage
            scan.metadata = dict(result.metadata or {})
            scan.save(
                update_fields=["status", "finished_at", "error", "coverage", "metadata"]
            )
            AuditLog.record(
                AuditLog.Event.SCAN_SUCCEEDED,
                scan=scan,
                checks=result.checks_run,
                detail=f"{len(result.findings)} finding(s)",
            )

    except Exception as exc:  # noqa: BLE001 - we record any failure on the scan
        logger.exception("run_scan: scan %s failed", scan_id)
        _fail(scan, f"{type(exc).__name__}: {exc}")
        return {
            "scan_id": str(scan.id),
            "status": Scan.Status.FAILED.value,
            "error": scan.error,
        }

    return {
        "scan_id": str(scan.id),
        "status": Scan.Status.SUCCEEDED.value,
        "finding_count": len(result.findings),
        "duration_seconds": scan.duration_seconds,
    }


def enqueue_scan(scan: Scan) -> None:
    """Hand ``scan`` to the Celery worker. Safe to call inside a transaction."""
    run_scan.delay(str(scan.id))
