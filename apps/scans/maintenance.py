"""Housekeeping (W-05): data retention and scans that never finish.

Run by the Celery beat schedule (``CELERY_BEAT_SCHEDULE`` in settings, every
15 minutes, task :func:`apps.scans.tasks.run_maintenance`) and by hand with
``manage.py cleanup``. Every step is idempotent and safe to run at any time.

Retention (``SCAN_RETENTION_DAYS``, default 90):

* scans created before the cutoff are deleted with everything that hangs on
  them: findings, discovered assets and the **PDF reports** (``ReportFile``
  rows, whose bytes live in the database). PDF rows older than the cutoff are
  also deleted on their own, whatever their scan, so no report outlives the
  retention period;
* targets with no scan left that were created before the cutoff are deleted
  (they hold nothing but a hostname or URL);
* monitoring runs (W-06) older than the cutoff are deleted too;
* audit-log entries are **not** touched: they keep their own 24-month period
  (``AuditLog``), and an entry whose scan is deleted keeps target, scanner,
  operator and checks (its ``scan`` link becomes empty).

Stuck work:

* a scan still ``queued`` after ``SCAN_STUCK_QUEUED_MINUTES`` (the worker or
  the broker was not there) and a scan still ``running`` after
  ``SCAN_STUCK_RUNNING_MINUTES`` (the worker died: the Celery hard time limit
  is minutes, not half an hour) are marked failed with a plain reason and a
  ``scan_failed`` audit entry. The switch is a conditional UPDATE on the old
  status, so a worker that finishes at the same moment is never overwritten
  by a stale decision, and ``run_scan`` never picks up a scan failed here;
* a PDF still ``pending`` after ``REPORT_STUCK_MINUTES`` since it was asked
  for is marked failed, so the user can ask again.

Public check (``apps.public``, when installed): overdue result e-mails are
sent and its requests and leads are deleted on their own schedule, see
:mod:`apps.public.maintenance`. This runs after the stuck scans are failed.

Deletes go in batches of :data:`BATCH_SIZE` so one run never holds a long
lock on the tables.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Optional

from django.apps import apps as django_apps
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import AuditLog, Scan, Target

logger = logging.getLogger("apps.scans.maintenance")

BATCH_SIZE = 500

STUCK_QUEUED_ERROR = ("Stopped by maintenance: the check was still waiting to start after "
                      "{minutes} minutes (the scan worker was not available).")
STUCK_RUNNING_ERROR = ("Stopped by maintenance: the check was still running after "
                       "{minutes} minutes; the scan worker stopped without finishing it.")


def retention_days() -> int:
    return int(getattr(settings, "SCAN_RETENTION_DAYS", 90))


def _minutes(name: str, default: int) -> int:
    return int(getattr(settings, name, default))


@dataclass
class MaintenanceResult:
    stuck_queued: int = 0
    stuck_running: int = 0
    stuck_reports: int = 0
    scans_deleted: int = 0
    reports_deleted: int = 0
    targets_deleted: int = 0
    # Public check (apps.public): overdue result e-mails and its retention.
    public_results_sent: int = 0
    public_requests_deleted: int = 0
    public_leads_deleted: int = 0

    def as_dict(self):
        return asdict(self)


def _report_file_model():
    try:
        return django_apps.get_model("web", "ReportFile")
    except LookupError:  # apps.web not installed
        return None


def fail_stuck_scans(now: Optional[datetime] = None, *, dry_run: bool = False):
    """Mark scans that never started or never finished as failed. Returns (queued, running)."""
    now = now or timezone.now()
    queued_minutes = _minutes("SCAN_STUCK_QUEUED_MINUTES", 60)
    running_minutes = _minutes("SCAN_STUCK_RUNNING_MINUTES", 30)
    plans = [
        (Scan.Status.QUEUED, {"created_at__lt": now - timedelta(minutes=queued_minutes)},
         STUCK_QUEUED_ERROR.format(minutes=queued_minutes)),
        (Scan.Status.RUNNING, {"started_at__lt": now - timedelta(minutes=running_minutes)},
         STUCK_RUNNING_ERROR.format(minutes=running_minutes)),
    ]
    counts = []
    for status, age_filter, message in plans:
        candidates = list(Scan.objects.filter(status=status, **age_filter)
                          .values_list("pk", flat=True)[:BATCH_SIZE])
        if dry_run:
            counts.append(len(candidates))
            continue
        done = 0
        for pk in candidates:
            with transaction.atomic():
                changed = Scan.objects.filter(pk=pk, status=status, **age_filter).update(
                    status=Scan.Status.FAILED, error=message, finished_at=now)
                if not changed:  # the worker moved it on meanwhile
                    continue
                scan = Scan.objects.select_related("target").get(pk=pk)
                AuditLog.record(AuditLog.Event.SCAN_FAILED, scan=scan, detail=message)
                done += 1
        counts.append(done)
    return tuple(counts)


def fail_stuck_reports(now: Optional[datetime] = None, *, dry_run: bool = False) -> int:
    ReportFile = _report_file_model()
    if ReportFile is None:
        return 0
    now = now or timezone.now()
    cutoff = now - timedelta(minutes=_minutes("REPORT_STUCK_MINUTES", 30))
    stuck = ReportFile.objects.filter(status=ReportFile.Status.PENDING, requested_at__lt=cutoff)
    # W-08: combined PDFs of website checks, same rule.
    CheckReportFile = django_apps.get_model("web", "CheckReportFile")
    stuck_checks = CheckReportFile.objects.filter(status=ReportFile.Status.PENDING,
                                                  requested_at__lt=cutoff)
    if dry_run:
        return stuck.count() + stuck_checks.count()
    return (stuck.update(status=ReportFile.Status.FAILED, finished_at=now)
            + stuck_checks.update(status=ReportFile.Status.FAILED, finished_at=now))


def _delete_in_batches(queryset, *, dry_run: bool) -> int:
    """Delete the rows of ``queryset`` (by primary key, in batches); return how many."""
    if dry_run:
        return queryset.count()
    total = 0
    while True:
        ids = list(queryset.values_list("pk", flat=True)[:BATCH_SIZE])
        if not ids:
            return total
        model = queryset.model
        model.objects.filter(pk__in=ids).delete()
        total += len(ids)


def delete_expired(now: Optional[datetime] = None, *, dry_run: bool = False):
    """Delete scans, PDFs and unused targets older than the retention period.

    Returns (scans, reports, targets) deleted. Reports counted here are the
    PDF rows deleted on their own; those deleted together with their scan are
    included in the scan count.
    """
    now = now or timezone.now()
    cutoff = now - timedelta(days=retention_days())
    ReportFile = _report_file_model()
    reports = 0
    if ReportFile is not None:
        reports = _delete_in_batches(
            ReportFile.objects.filter(created_at__lt=cutoff), dry_run=dry_run)
    runs = django_apps.get_model("web", "MonitorRun") if _report_file_model() else None
    if runs is not None:  # W-06 monitoring runs: dates and a traffic light only
        _delete_in_batches(runs.objects.filter(started_at__lt=cutoff), dry_run=dry_run)
    if runs is not None:  # W-08 website checks (and their combined PDFs)
        checks = django_apps.get_model("web", "WebsiteCheck")
        reports += _delete_in_batches(
            django_apps.get_model("web", "CheckReportFile").objects.filter(
                created_at__lt=cutoff), dry_run=dry_run)
        _delete_in_batches(checks.objects.filter(started_at__lt=cutoff), dry_run=dry_run)
    scans = _delete_in_batches(Scan.objects.filter(created_at__lt=cutoff), dry_run=dry_run)
    unused = Target.objects.filter(created_at__lt=cutoff)
    if dry_run:
        # Targets whose last scans are about to go count as unused too.
        unused = unused.exclude(scans__created_at__gte=cutoff)
    else:
        unused = unused.filter(scans__isnull=True)
    targets = _delete_in_batches(unused.distinct(), dry_run=dry_run)
    return scans, reports, targets


def run(now: Optional[datetime] = None, *, dry_run: bool = False) -> MaintenanceResult:
    """All maintenance steps; stuck work first, then retention."""
    now = now or timezone.now()
    result = MaintenanceResult()
    result.stuck_queued, result.stuck_running = fail_stuck_scans(now, dry_run=dry_run)
    result.stuck_reports = fail_stuck_reports(now, dry_run=dry_run)
    if django_apps.is_installed("apps.public"):
        # After the stuck scans are failed, so their requests count as finished.
        from apps.public import maintenance as public_maintenance

        for key, value in public_maintenance.run(now, dry_run=dry_run).items():
            setattr(result, key, value)
    result.scans_deleted, result.reports_deleted, result.targets_deleted = delete_expired(
        now, dry_run=dry_run)
    logger.info("maintenance%s: %s", " (dry run)" if dry_run else "",
                ", ".join(f"{k}={v}" for k, v in result.as_dict().items()))
    return result
