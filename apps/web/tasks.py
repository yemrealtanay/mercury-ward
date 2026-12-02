"""Background work of the web interface: PDF reports (W-04), monitoring (W-06),
automatic ownership verification (W-07)."""

from __future__ import annotations

import logging

from celery import shared_task
from django.db import transaction
from django.utils import timezone

logger = logging.getLogger("apps.web.reports")


@shared_task
def render_report_pdf(report_file_id: int) -> str:
    """Render one PDF report into its :class:`~apps.web.models.ReportFile` row.

    Idempotent: a row that is already ready is left alone. Any error marks
    the row failed; the error itself is only logged by type (report content
    is never logged).
    """
    from reports import render_report

    from .models import ReportFile

    try:
        row = ReportFile.objects.select_related("scan", "scan__target").get(pk=report_file_id)
    except ReportFile.DoesNotExist:
        return "missing"
    if row.status == ReportFile.Status.READY:
        return "ready"
    try:
        content = render_report(row.scan, row.kind, row.fmt)
    except Exception as exc:  # noqa: BLE001 - recorded on the row
        logger.warning("PDF report %s failed: %s", row.pk, type(exc).__name__)
        ReportFile.objects.filter(pk=row.pk).update(
            status=ReportFile.Status.FAILED, finished_at=timezone.now())
        return "failed"
    ReportFile.objects.filter(pk=row.pk).update(
        status=ReportFile.Status.READY, content=content, size=len(content),
        finished_at=timezone.now())
    return "ready"


def enqueue_report_pdf(row) -> None:
    """Queue the PDF task once the row is committed; mark it failed if the broker is down."""
    from .models import ReportFile

    def _send():
        try:
            render_report_pdf.delay(row.pk)
        except Exception as exc:  # noqa: BLE001 - broker unavailable
            logger.warning("PDF report %s could not be queued: %s", row.pk, type(exc).__name__)
            ReportFile.objects.filter(pk=row.pk).update(
                status=ReportFile.Status.FAILED, finished_at=timezone.now())

    transaction.on_commit(_send)


@shared_task
def render_check_pdf(report_file_id: int) -> str:
    """Render the combined PDF of one website check (W-08); same rules as above."""
    from reports import render_combined_report

    from .checks import scans_of
    from .models import CheckReportFile

    try:
        row = CheckReportFile.objects.select_related("website_check").get(pk=report_file_id)
    except CheckReportFile.DoesNotExist:
        return "missing"
    if row.status == CheckReportFile.Status.READY:
        return "ready"
    try:
        content = render_combined_report(scans_of(row.website_check), row.kind, "pdf")
    except Exception as exc:  # noqa: BLE001 - recorded on the row
        logger.warning("check PDF report %s failed: %s", row.pk, type(exc).__name__)
        CheckReportFile.objects.filter(pk=row.pk).update(
            status=CheckReportFile.Status.FAILED, finished_at=timezone.now())
        return "failed"
    CheckReportFile.objects.filter(pk=row.pk).update(
        status=CheckReportFile.Status.READY, content=content, size=len(content),
        finished_at=timezone.now())
    return "ready"


def enqueue_check_pdf(row) -> None:
    """Queue :func:`render_check_pdf` after commit; mark the row failed if the broker is down."""
    from .models import CheckReportFile

    def _send():
        try:
            render_check_pdf.delay(row.pk)
        except Exception as exc:  # noqa: BLE001 - broker unavailable
            logger.warning("check PDF report %s could not be queued: %s", row.pk,
                           type(exc).__name__)
            CheckReportFile.objects.filter(pk=row.pk).update(
                status=CheckReportFile.Status.FAILED, finished_at=timezone.now())

    transaction.on_commit(_send)


@shared_task
def run_monitoring() -> dict:
    """Scheduled passive checks and their summary e-mails (W-06, :mod:`.monitoring`)."""
    from . import monitoring

    return monitoring.run()


@shared_task
def run_auto_verify() -> dict:
    """Look for pending verification records (W-07, :mod:`.autoverify`)."""
    from . import autoverify

    return autoverify.run_due()
