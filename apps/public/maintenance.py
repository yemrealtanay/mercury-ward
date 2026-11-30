"""Housekeeping of the public check, run by :func:`apps.scans.maintenance.run`
(``celery beat`` every 15 minutes, and ``manage.py cleanup``).

* **Result e-mails that were not sent:** a confirmed request whose scans have
  all finished, or whose time limit (``PUBLIC_SCAN_TIMEOUT_MINUTES``) is over,
  gets its e-mail now (the watch task was lost, or sending failed before).
  Stuck scans are failed by the scan maintenance first, so they count as
  finished here.
* **Retention:**

  - requests never confirmed: deleted ``PUBLIC_UNCONFIRMED_RETENTION_DAYS``
    (7) after they were made;
  - all other requests: deleted after ``SCAN_RETENTION_DAYS`` (90), like
    their scans (which the scan maintenance deletes);
  - leads (contact consent given): deleted ``PUBLIC_LEAD_RETENTION_DAYS``
    (365) after the consent was confirmed.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, Optional

from django.conf import settings
from django.utils import timezone

from .models import PublicLead, PublicScanRequest

BATCH_SIZE = 200


def _days(name: str, default: int) -> int:
    return int(getattr(settings, name, default))


def _delete(queryset, *, dry_run: bool) -> int:
    if dry_run:
        return queryset.count()
    total = 0
    while True:
        ids = list(queryset.values_list("pk", flat=True)[:BATCH_SIZE])
        if not ids:
            return total
        queryset.model.objects.filter(pk__in=ids).delete()
        total += len(ids)


def send_due_results(now: Optional[datetime] = None, *, dry_run: bool = False) -> int:
    from .service import finalize, is_due

    now = now or timezone.now()
    due = [req for req in PublicScanRequest.objects.filter(
        status=PublicScanRequest.Status.SCANNING)[:BATCH_SIZE] if is_due(req, now)]
    if dry_run:
        return len(due)
    return sum(1 for req in due if finalize(req.pk) in (
        PublicScanRequest.Status.REPORTED, PublicScanRequest.Status.NOTHING_RAN))


def delete_expired(now: Optional[datetime] = None, *, dry_run: bool = False):
    """Returns (requests, leads) deleted."""
    now = now or timezone.now()
    S = PublicScanRequest.Status
    unconfirmed = PublicScanRequest.objects.filter(
        status=S.PENDING,
        created_at__lt=now - timedelta(days=_days("PUBLIC_UNCONFIRMED_RETENTION_DAYS", 7)))
    old = PublicScanRequest.objects.exclude(status=S.PENDING).filter(
        created_at__lt=now - timedelta(days=_days("SCAN_RETENTION_DAYS", 90)))
    leads = PublicLead.objects.filter(
        confirmed_at__lt=now - timedelta(days=_days("PUBLIC_LEAD_RETENTION_DAYS", 365)))
    requests = _delete(unconfirmed, dry_run=dry_run) + _delete(old, dry_run=dry_run)
    return requests, _delete(leads, dry_run=dry_run)


def run(now: Optional[datetime] = None, *, dry_run: bool = False) -> Dict[str, int]:
    now = now or timezone.now()
    results_sent = send_due_results(now, dry_run=dry_run)
    requests, leads = delete_expired(now, dry_run=dry_run)
    return {"public_results_sent": results_sent, "public_requests_deleted": requests,
            "public_leads_deleted": leads}
