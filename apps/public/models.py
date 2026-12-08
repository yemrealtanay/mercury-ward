"""Public check requests and leads.

A :class:`PublicScanRequest` is one form submission: who asked (e-mail, name,
company), for which hostname, which form texts they agreed to and when. It
starts ``pending`` until the e-mail address is confirmed (double opt-in), then
runs the passive checks (``scanning``) and ends when the one result e-mail has
been sent (``reported``, or ``nothing_ran`` when no check could run).

A :class:`PublicLead` exists only for a confirmed request whose sender ticked
the separate, optional contact box. Iceberg staff see the contact details and
progress of every request in a read-only admin list (never the report, the
findings or the confirmation token; a request without contact consent is
marked "do not contact"); only leads go into the CSV export.

No IP address is stored anywhere here: the form limits use hashed counters in
the cache (:mod:`apps.core.ratelimit`) that expire on their own.

Retention (:mod:`apps.public.maintenance`): unconfirmed requests 7 days,
confirmed requests as long as their scans (``SCAN_RETENTION_DAYS``, 90), leads
``PUBLIC_LEAD_RETENTION_DAYS`` (365) after the consent was confirmed.
"""

from __future__ import annotations

import uuid

from django.db import models


class PublicScanRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Waiting for e-mail confirmation"
        SCANNING = "scanning", "Checks running"
        SENDING = "sending", "Sending the result e-mail"
        REPORTED = "reported", "Result e-mail sent"
        NOTHING_RAN = "nothing_ran", "No check could run (e-mail sent)"
        SEND_FAILED = "send_failed", "Result e-mail could not be sent"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(max_length=254)
    full_name = models.CharField(max_length=200, blank=True)
    company = models.CharField(max_length=200, blank=True)
    hostname = models.CharField(max_length=253)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING,
                              db_index=True)
    #: Version of the form texts (authorisation and contact boxes) agreed to.
    consent_version = models.CharField(max_length=32)
    #: When the "I am allowed to have this website checked" box was ticked.
    authorised_at = models.DateTimeField()
    contact_consent = models.BooleanField(default=False)
    contact_consent_at = models.DateTimeField(null=True, blank=True)
    #: SHA-256 of the single-use confirmation nonce; empty once used.
    confirm_token_hash = models.CharField(max_length=64, blank=True)
    confirm_expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    scans_started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    send_attempts = models.PositiveSmallIntegerField(default=0)
    #: Traffic light of the combined result ("red", "amber", "green"; empty
    #: when nothing could be checked).
    light = models.CharField(max_length=8, blank=True)
    scans = models.ManyToManyField("scans.Scan", blank=True, related_name="public_requests")

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "free check request"
        verbose_name_plural = "free check requests"

    def __str__(self) -> str:  # no e-mail address or name
        return f"Public check {self.pk} ({self.hostname}, {self.status})"


class PublicLead(models.Model):
    """A confirmed request whose sender agreed to be contacted about the results."""

    request = models.OneToOneField(PublicScanRequest, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="lead")
    email = models.EmailField(max_length=254)
    full_name = models.CharField(max_length=200, blank=True)
    company = models.CharField(max_length=200, blank=True)
    hostname = models.CharField(max_length=253)
    consent_version = models.CharField(max_length=32)
    #: When the contact box was ticked on the form.
    consented_at = models.DateTimeField()
    #: When the e-mail address was confirmed (the consent counts from here).
    confirmed_at = models.DateTimeField(db_index=True)
    light = models.CharField(max_length=12, blank=True)
    notified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-confirmed_at"]
        verbose_name = "lead (contact consent)"
        verbose_name_plural = "leads (contact consent)"

    def __str__(self) -> str:
        return f"Lead {self.pk} ({self.hostname})"
