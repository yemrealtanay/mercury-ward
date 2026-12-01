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


class Monitor(models.Model):
    """Scheduled passive checks of one website (W-06).

    Weekly or monthly, the scheduler (:mod:`apps.web.monitoring`) runs the
    same passive checks as the quick check, through the same policy gate,
    audit log and limits, and e-mails a short summary to the account's
    e-mail address. Active checks are never scheduled (V1 scope).
    """

    class Frequency(models.TextChoices):
        OFF = "off", "Off"
        WEEKLY = "weekly", "Every week"
        MONTHLY = "monthly", "Every month"

    domain = models.OneToOneField(Domain, on_delete=models.CASCADE, related_name="monitor")
    frequency = models.CharField(max_length=10, choices=Frequency.choices,
                                 default=Frequency.OFF)
    next_run_at = models.DateTimeField(null=True, blank=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [models.Index(fields=["frequency", "next_run_at"],
                                name="web_monitor_due_idx")]

    def __str__(self) -> str:
        return f"{self.domain.hostname} ({self.frequency})"


class MonitorRun(models.Model):
    """One scheduled run: the scans it started and whether the summary went out."""

    class Status(models.TextChoices):
        RUNNING = "running", "Checks running"
        SENT = "sent", "Summary e-mailed"
        NOT_SENT = "not_sent", "Summary not e-mailed"
        POSTPONED = "postponed", "Postponed"

    monitor = models.ForeignKey(Monitor, on_delete=models.CASCADE, related_name="runs")
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.RUNNING)
    #: Traffic light of the run's results ("red", "amber", "green"; empty
    #: while running or when no check succeeded).
    light = models.CharField(max_length=10, blank=True)
    #: Plain reason shown on the domain page (no scanner output).
    note = models.CharField(max_length=255, blank=True)
    scans = models.ManyToManyField("scans.Scan", blank=True, related_name="monitor_runs")

    class Meta:
        ordering = ["-started_at"]
        indexes = [models.Index(fields=["status", "started_at"],
                                name="web_monitorrun_status_idx")]

    def __str__(self) -> str:
        return f"run of {self.monitor_id} at {self.started_at:%Y-%m-%d %H:%M} ({self.status})"


class AutoVerify(models.Model):
    """Automatic re-checks of a pending ownership verification (W-07).

    Started when the user begins a verification, gets a new code, sends the
    record to their web person or checks by hand without success; the
    scheduler (:mod:`apps.web.autoverify`) then looks at the TXT record on
    a back-off schedule for ``WINDOW`` and e-mails the account when it is
    found. Holds no token and no DNS data, only the schedule.
    """

    class Outcome(models.TextChoices):
        PENDING = "", "Checking"
        VERIFIED = "verified", "Verified automatically"
        VERIFIED_BY_HAND = "by_hand", "Verified"
        EXPIRED = "expired", "Stopped checking"
        STOPPED = "stopped", "Stopped"

    verification = models.OneToOneField("scans.DomainVerification", on_delete=models.CASCADE,
                                        related_name="auto_verify")
    started_at = models.DateTimeField(default=timezone.now)
    attempts = models.PositiveIntegerField(default=0)
    next_check_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    outcome = models.CharField(max_length=10, choices=Outcome.choices, blank=True,
                               default=Outcome.PENDING)

    class Meta:
        indexes = [models.Index(fields=["finished_at", "next_check_at"],
                                name="web_autoverify_due_idx")]

    def __str__(self) -> str:
        return f"auto-verify {self.verification_id} ({self.outcome or 'pending'})"
