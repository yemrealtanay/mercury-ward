"""Web interface data (W-02).

A :class:`Domain` is a hostname a user added in the web interface, so it can
be listed and checked without any verification. Ownership proof stays in
``apps.scans.models.DomainVerification`` (per user and exact hostname); a
Domain row grants nothing on its own.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone


class Domain(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="web_domains",
    )
    hostname = models.CharField(max_length=253)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["hostname"]
        constraints = [
            models.UniqueConstraint(fields=["user", "hostname"],
                                    name="uniq_web_domain_user_hostname"),
        ]

    def __str__(self) -> str:
        return self.hostname


class ReportFile(models.Model):
    """A PDF report rendered in the worker (W-04).

    PDFs can take many seconds (WeasyPrint), so they are made by a Celery
    task and kept here; HTML reports are fast and rendered on request. A
    scan's results do not change once it has succeeded, so one file per
    (scan, kind) is enough. Deleted with its scan, and in any case after
    ``SCAN_RETENTION_DAYS`` (:mod:`apps.scans.maintenance`).
    """

    class Status(models.TextChoices):
        PENDING = "pending", "Preparing"
        READY = "ready", "Ready"
        FAILED = "failed", "Failed"

    scan = models.ForeignKey("scans.Scan", on_delete=models.CASCADE,
                             related_name="report_files")
    kind = models.CharField(max_length=20)
    fmt = models.CharField(max_length=10, default="pdf")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    content = models.BinaryField(null=True, blank=True, editable=False)
    size = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    #: When the PDF was last asked for (first request or a retry after a
    #: failure); the maintenance task fails rows pending for too long (W-05).
    requested_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["scan", "kind", "fmt"],
                                    name="uniq_web_report_file_scan_kind_fmt"),
        ]

    def __str__(self) -> str:
        return f"{self.kind} {self.fmt} for scan {self.scan_id} ({self.status})"
