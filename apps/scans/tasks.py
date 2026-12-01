"""Celery tasks that execute scans.

The worker process is the only place where scanners actually run: the API
creates a ``Scan`` row in ``queued`` state and hands the primary key to Celery.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from scanners import ScannerValidationError
from scanners.redact import redact_scan_result, redact_text, redact_value
from scanners.registry import scanners

from .models import AuditLog, DiscoveredAsset, Finding, Scan
from .policy import ScanNotAllowed, assert_scan_allowed, browser_scans_mode

logger = logging.getLogger(__name__)

#: Keep tracebacks readable in the DB/admin without storing megabytes.
MAX_ERROR_LENGTH = 4000


def _truncate(text: str, limit: int = MAX_ERROR_LENGTH) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def _fail(scan: Scan, message: str) -> None:
    """Mark ``scan`` failed with ``message`` and a finished timestamp.

    The message is redacted before it is truncated, so a cut-off secret is
    still recognised.
    """
    scan.status = Scan.Status.FAILED
    scan.error = _truncate(redact_text(message))
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "error", "finished_at"])
    AuditLog.record(AuditLog.Event.SCAN_FAILED, scan=scan, detail=scan.error)


@shared_task
def run_scan(scan_id: str) -> dict:
    """Execute one scan and persist its findings.

    Only a scan in ``queued`` state is run. The queued -> running switch is a
    single conditional UPDATE, so if the broker delivers the same task twice
    (or two workers race) exactly one of them runs the scanner; the others
    return ``{"status": "skipped"}`` without touching the scan.

    Returns a small dict describing the outcome, which is handy both from
    Celery's result backend and from tests running in eager mode.
    """
    try:
        exists = Scan.objects.filter(pk=scan_id).exists()
    except (ValidationError, ValueError, TypeError):
        exists = False
    if not exists:
        logger.warning("run_scan: scan %s does not exist", scan_id)
        return {"scan_id": str(scan_id), "status": "missing"}

    claimed = Scan.objects.filter(pk=scan_id, status=Scan.Status.QUEUED).update(
        status=Scan.Status.RUNNING,
        started_at=timezone.now(),
        finished_at=None,
        error="",
    )
    scan = Scan.objects.select_related("target", "user").get(pk=scan_id)
    if not claimed:
        logger.info("run_scan: scan %s is %s, not queued; skipping", scan_id, scan.status)
        return {"scan_id": str(scan.id), "status": "skipped", "scan_status": scan.status}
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
            assert_scan_allowed(scanner, scan.target, scan.user, recheck_dns=True)
        except ScanNotAllowed as exc:
            AuditLog.record(AuditLog.Event.SCAN_REJECTED, scan=scan, detail=str(exc))
            raise
        try:
            scanner.validate(scan.target)
        except ScannerValidationError as exc:
            raise ValueError(f"Target rejected by scanner: {exc}") from exc

        # S2-04: the one mandatory redaction point. Everything the scanner
        # returned is redacted here, before anything is written, so no
        # scanner can skip it and no scanner has to remember it.
        result = redact_scan_result(scanner.run(scan.target, scan=scan))

        with transaction.atomic():
            Finding.objects.bulk_create(
                [
                    Finding(
                        scan=scan,
                        severity=finding.severity,
                        title=finding.title[:255],
                        code=finding.code,
                        description=finding.description,
                        location=finding.location[:1024],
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
        skipped = getattr(exc, "checks_skipped", None)
        if skipped:
            # The scanner said which checks did not run and why (e.g. the
            # browser sandbox is unavailable): keep that as the coverage.
            scan.coverage = redact_value({"checks_run": [], "checks_skipped": list(skipped)})
            scan.save(update_fields=["coverage"])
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


def mark_enqueue_failed(scan: Scan, exc: BaseException) -> None:
    """Record that ``scan`` never reached the broker (it will not run)."""
    _fail(scan, f"Could not enqueue scan: {type(exc).__name__}: {exc}")


def scan_queue(slug: str):
    """The Celery queue for a scan of ``slug``, or ``None`` for the default queue.

    With ``BROWSER_SCANS="queue"`` the browser scanners go to
    ``settings.BROWSER_QUEUE``, which only the separate browser worker serves
    (``docker/start.sh browser-worker``); everything else, and every scanner in
    the other modes, uses the default queue of the normal worker.
    """
    if browser_scans_mode() != "queue" or not scanners.has(slug):
        return None
    if not getattr(scanners.get(slug), "uses_browser", False):
        return None
    return settings.BROWSER_QUEUE


def enqueue_scan(scan: Scan) -> None:
    """Hand ``scan`` to the Celery worker once the surrounding transaction commits.

    Sending inside an open transaction would let the worker look for a row it
    cannot see yet (or one that is later rolled back). Outside a transaction
    (autocommit, the API's normal case) the task is sent immediately, and a
    broker error is recorded on the scan and re-raised to the caller. Browser
    scanners may go to their own queue (:func:`scan_queue`).
    """
    scan_id = str(scan.id)
    queue = scan_queue(scan.scanner)

    def _send() -> None:
        try:
            if queue:
                run_scan.apply_async((scan_id,), queue=queue)
            else:
                run_scan.delay(scan_id)
        except Exception as exc:
            mark_enqueue_failed(scan, exc)
            raise

    transaction.on_commit(_send)


@shared_task
def run_maintenance() -> dict:
    """Retention and stuck-scan housekeeping (W-05), see :mod:`apps.scans.maintenance`."""
    from . import maintenance

    outcome = maintenance.run().as_dict()
    _record_maintenance_heartbeat()
    return outcome


def _record_maintenance_heartbeat() -> None:
    """Remember when housekeeping last ran (shown on the staff deployment check
    page, so beat + worker can be checked without the host's logs)."""
    from django.core.cache import cache
    from django.utils import timezone

    from apps.core.views import MAINTENANCE_HEARTBEAT_KEY

    try:
        cache.set(MAINTENANCE_HEARTBEAT_KEY,
                  timezone.now().strftime("%Y-%m-%d %H:%M UTC"), timeout=7 * 24 * 3600)
    except Exception:  # the cache is a convenience; housekeeping already ran
        logger.warning("could not record the housekeeping heartbeat")
