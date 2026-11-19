"""Data model for Mercuryward scans.

A ``Target`` is *what* gets scanned (a domain, IP, URL or repository).
A ``Scan`` is one run of one scanner against a target; it is the unit the API
creates and the Celery worker executes. A ``Finding`` is a single issue the
scanner reported during that run.
"""

from __future__ import annotations

import uuid
from typing import Iterable, List

from django.db import models


class Target(models.Model):
    """Something that can be scanned."""

    class Kind(models.TextChoices):
        DOMAIN = "domain", "Domain"
        IP = "ip", "IP address"
        URL = "url", "URL"
        REPOSITORY = "repository", "Repository"

    name = models.CharField(max_length=255)
    kind = models.CharField(
        max_length=32,
        choices=Kind.choices,
        default=Kind.DOMAIN,
        db_index=True,
    )
    value = models.CharField(max_length=1024)
    #: Set when ownership was verified (DNS TXT record). Active scanners
    #: refuse targets without it. The verification flow itself comes in B4.
    verified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["kind", "value"],
                name="uniq_target_kind_value",
            ),
        ]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.get_kind_display()} {self.value}"


class Scan(models.Model):
    """A single execution of a scanner against a target."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    target = models.ForeignKey(
        Target,
        on_delete=models.CASCADE,
        related_name="scans",
    )
    scanner = models.CharField(max_length=100)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.QUEUED,
        db_index=True,
    )
    requested_by = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True)
    #: Coverage section: {"checks_run": [...], "checks_skipped": [{check, reason}]}
    coverage = models.JSONField(default=dict, blank=True)
    #: Technical run details from the scanner (status code, timings, ...).
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status", "created_at"], name="scan_status_created_idx"),
            models.Index(fields=["scanner", "created_at"], name="scan_scanner_created_idx"),
        ]

    def __str__(self) -> str:
        return f"Scan {self.id} ({self.scanner} on {self.target.value})"

    @property
    def duration_seconds(self) -> float | None:
        """Wall-clock duration of the run, or ``None`` if it has not finished."""
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def is_terminal(self) -> bool:
        return self.status in {self.Status.SUCCEEDED, self.Status.FAILED}


class Finding(models.Model):
    """One issue reported by a scanner during a scan."""

    class Severity(models.TextChoices):
        INFO = "info", "Info"
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    #: Higher number == more severe. SQL cannot order by the declared choice
    #: order, so we keep an explicit rank for Python-side sorting.
    SEVERITY_RANK = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }

    scan = models.ForeignKey(
        Scan,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.INFO,
        db_index=True,
    )
    title = models.CharField(max_length=255)
    #: Stable finding code ``<scanner-slug>.<short-kebab-name>`` used to look up
    #: the hand-written explanation. Blank for rows created before S1-07.
    code = models.CharField(max_length=100, blank=True, db_index=True)
    description = models.TextField(blank=True)
    location = models.CharField(max_length=1024, blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]
        indexes = [
            models.Index(fields=["scan", "severity"], name="finding_scan_severity_idx"),
        ]

    def __str__(self) -> str:
        return f"[{self.get_severity_display()}] {self.title}"

    @property
    def severity_rank(self) -> int:
        return self.SEVERITY_RANK.get(self.severity, -1)

    @classmethod
    def sorted_findings(cls, findings: Iterable["Finding"]) -> List["Finding"]:
        """Return findings most-severe first, oldest first within a severity."""
        return sorted(
            findings,
            key=lambda f: (-f.severity_rank, f.pk or 0),
        )


class AuditLog(models.Model):
    """Append-only record of every scan action (project hard rule).

    Stores time, target, operator/account and checks run. Kept for 24 months
    (retention task comes in D2).
    """

    class Event(models.TextChoices):
        SCAN_REQUESTED = "scan_requested", "Scan requested"
        SCAN_REJECTED = "scan_rejected", "Scan rejected"
        SCAN_STARTED = "scan_started", "Scan started"
        SCAN_SUCCEEDED = "scan_succeeded", "Scan succeeded"
        SCAN_FAILED = "scan_failed", "Scan failed"

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    event = models.CharField(max_length=32, choices=Event.choices, db_index=True)
    scan = models.ForeignKey(
        Scan, null=True, blank=True, on_delete=models.SET_NULL, related_name="audit_logs"
    )
    target_value = models.CharField(max_length=1024, blank=True)
    scanner = models.CharField(max_length=100, blank=True)
    operator = models.CharField(max_length=255, blank=True)
    checks = models.JSONField(default=list, blank=True)
    detail = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.event} {self.target_value}"

    @classmethod
    def record(cls, event, *, scan=None, target_value="", scanner="", operator="",
               checks=None, detail=""):
        if scan is not None:
            target_value = target_value or scan.target.value
            scanner = scanner or scan.scanner
            operator = operator or scan.requested_by
        return cls.objects.create(
            event=event,
            scan=scan,
            target_value=(target_value or "")[:1024],
            scanner=(scanner or "")[:100],
            operator=(operator or "")[:255],
            checks=list(checks or []),
            detail=(detail or "")[:4000],
        )


class DiscoveredAsset(models.Model):
    """A hostname discovered during a scan (e.g. via certificate transparency).

    Unique per (scan, hostname). ``ip_addresses`` is a JSON list of resolved
    addresses (empty when the name did not resolve). ``is_public`` is True only
    when every resolved address is a public IP. Discovery never connects to
    the hosts; it only uses public sources and DNS.
    """

    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="assets")
    hostname = models.CharField(max_length=1024)
    ip_addresses = models.JSONField(default=list, blank=True)
    is_public = models.BooleanField(default=False)
    source = models.CharField(max_length=64, default="crt.sh")
    first_seen = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["hostname"]
        constraints = [
            models.UniqueConstraint(
                fields=["scan", "hostname"],
                name="uniq_discovered_asset_scan_hostname",
            ),
        ]
        indexes = [
            models.Index(fields=["scan", "hostname"], name="discovered_asset_scan_host_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.hostname} ({self.source})"
