"""Data model for Mercuryward scans.

A ``Target`` is *what* gets scanned (a domain, IP, URL or repository).
A ``Scan`` is one run of one scanner against a target; it is the unit the API
creates and the Celery worker executes. A ``Finding`` is a single issue the
scanner reported during that run.
"""

from __future__ import annotations

import uuid
from typing import Iterable, List
from urllib.parse import urlsplit, urlunsplit

from django.conf import settings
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
    # Ownership is not a property of the target: it is per user + exact
    # hostname, see ``DomainVerification``.
    created_at = models.DateTimeField(auto_now_add=True)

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
    #: The account the scan belongs to and runs for (policy, ownership,
    #: who may read it). ``None`` for rows created before S1-10 and for
    #: anonymous scans in local development (SCAN_API_REQUIRE_AUTH=False).
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scans",
    )
    #: Display name of the operator, kept for the audit trail.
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
        DOMAIN_VERIFICATION_REQUESTED = (
            "domain_verification_requested", "Domain verification requested"
        )
        DOMAIN_VERIFIED = "domain_verified", "Domain verified"
        DOMAIN_VERIFICATION_FAILED = "domain_verification_failed", "Domain verification failed"
        DOMAIN_VERIFICATION_REVOKED = (
            "domain_verification_revoked", "Domain verification revoked"
        )
        DOMAIN_TOKEN_ROTATED = "domain_token_rotated", "Domain verification token rotated"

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

    def save(self, *args, **kwargs):
        # S2-04: detail and checks are free text (exception messages, scanner
        # output); redact them on every write, whoever creates the entry.
        from scanners.redact import redact_text, redact_value

        self.detail = redact_text(self.detail or "")[:4000]
        self.checks = redact_value(list(self.checks or []))
        super().save(*args, **kwargs)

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


def normalize_hostname(value: str) -> str:
    """Canonical hostname for ownership checks, or ``""`` if there is none.

    Accepts a bare hostname or a URL: lower-cases it, drops a port and the
    trailing root dot. ``EXAMPLE.com.``, ``example.com:443`` and
    ``https://Example.COM./path`` all become ``example.com``. Nothing else is
    folded: ``shop.example.com`` stays distinct from ``example.com``.
    """
    text =(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    else:
        host = text.split("/", 1)[0]
        if host.count(":") == 1:  # host:port (an IPv6 literal has more colons)
            host = host.split(":", 1)[0]
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253 or any(c.isspace() for c in host) or "@" in host:
        return ""
    return host


_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_target_value(kind: str, value: str) -> str:
    """Canonical spelling of a target value so variants map to one ``Target``.

    * domain: surrounding whitespace and trailing root dots are dropped and
      the name is lower-cased (``" Example.COM. "`` -> ``example.com``).
    * url: scheme and host are lower-cased, the host's trailing dot, a default
      port, a bare ``/`` path and the fragment are dropped
      (``HTTPS://Example.com.:443/`` -> ``https://example.com``). Path and
      query keep their case. A value that does not parse as an absolute URL
      is only stripped, so the scanner's own validation still rejects it.
    * other kinds: only surrounding whitespace is dropped.
    """
    text = (value or "").strip()
    if kind == Target.Kind.DOMAIN:
        return text.lower().rstrip(".")
    if kind != Target.Kind.URL:
        return text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return text
    host = parts.hostname
    if not parts.scheme or not host or "@" in parts.netloc:
        return text  # leave odd values (userinfo, no host) to the scanner
    scheme = parts.scheme.lower()
    host = host.rstrip(".")
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    path = "" if parts.path == "/" else parts.path
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def bare_https_hostname(kind: str, value: str) -> str:
    """Hostname if ``value`` is a URL that names nothing but an HTTPS host.

    ``https://Example.com/`` names exactly what the domain target
    ``example.com`` names (scanners default a domain to ``https://<host>``), so
    the API stores both as one domain ``Target``. Returns ``""`` for anything
    else (plain http, a path, a query, a non-default port, userinfo).
    """
    if kind != Target.Kind.URL:
        return ""
    canonical = normalize_target_value(kind, value)
    parts = urlsplit(canonical)
    if parts.scheme != "https" or parts.path or parts.query or parts.port is not None:
        return ""
    if "@" in parts.netloc or not parts.hostname or ":" in parts.hostname:
        return ""
    return parts.hostname


class DomainVerification(models.Model):
    """Proof that one user controls one exact hostname (B4).

    Proof is a DNS TXT record at ``_mercuryward.<hostname>`` whose value is
    exactly ``mw-verify=<token>``. A row covers only its own hostname:
    ``example.com`` does not cover ``shop.example.com`` and vice versa.
    ``verified_at`` is ``None`` until a check succeeds and is cleared again
    when a re-check finds the record gone or changed.

    The token is a secret between the user and the DNS zone; it must never be
    written to logs, audit entries, error messages or API responses.
    """

    class Method(models.TextChoices):
        DNS_TXT = "dns_txt", "DNS TXT record"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="domain_verifications",
    )
    hostname = models.CharField(max_length=253)
    token = models.CharField(max_length=128)
    method = models.CharField(max_length=16, choices=Method.choices, default=Method.DNS_TXT)
    verified_at = models.DateTimeField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["hostname", "user_id"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "hostname"],
                name="uniq_domain_verification_user_hostname",
            ),
        ]

    def save(self, *args, **kwargs):
        self.hostname = normalize_hostname(self.hostname)
        super().save(*args, **kwargs)

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None

    def __str__(self) -> str:  # never include the token
        state = "verified" if self.is_verified else "pending"
        return f"{self.hostname} ({state})"

    def __repr__(self) -> str:
        return f"<DomainVerification {self.pk} user={self.user_id} {self}>"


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


#: The longest note a user may add when marking a finding (plain text).
FEEDBACK_NOTE_MAX_CHARS = 500


class FindingFeedback(models.Model):
    """A user's mark "not applicable" on one finding code of one target.

    One row per (user, target, code); removing the mark deletes the row. In
    later reports of the same user and target the finding is not deleted: it
    is listed in its own section and left out of the traffic light, counts and
    to-do lists (``apps.scans.feedback``). The note is plain text, shown only
    to the user who wrote it (never in reports, e-mails or the admin).
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="finding_feedback",
    )
    target = models.ForeignKey(
        Target,
        on_delete=models.CASCADE,
        related_name="finding_feedback",
    )
    code = models.CharField("finding code", max_length=100)
    note = models.TextField(blank=True, max_length=FEEDBACK_NOTE_MAX_CHARS)
    created_at = models.DateTimeField("marked on", auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name = "finding marked as not applicable"
        verbose_name_plural = "findings marked as not applicable"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "target", "code"],
                name="uniq_finding_feedback_user_target_code",
            ),
        ]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.code} (not applicable)"
