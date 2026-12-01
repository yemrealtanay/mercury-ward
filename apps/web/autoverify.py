"""Automatic ownership verification (W-07).

After a user starts a verification, they (or their web person) add the TXT
record at some later point, and DNS takes a while to show it. Instead of
making them come back and press "check now", the scheduler looks at the
record for them and e-mails the account once it is found.

* **When it starts** (:func:`schedule`): starting a verification, getting a
  new code, sending the record to the web person, or a manual check that
  did not find it. Each start resets the schedule.
* **How often:** after 5, 10, 15 and 30 minutes, then 1, 2, 4 and 8 hours,
  then every 12 hours, for :data:`WINDOW` (7 days) from the start. After
  that it stops; the page says so and the user can check by hand.
* **What a check is:** exactly :func:`apps.scans.verification.check` for the
  user's own row (public-address test, exact token match, rotation-safe
  update), with the operator ``auto:<name>``. Failures that change nothing
  are not audited (``audit_unchanged_failures=False``); becoming verified is
  audited as always.
* **No double checks:** a check is claimed by moving ``next_check_at``
  forward with a conditional UPDATE before the DNS lookup, so two ticks or
  two workers never check the same row at the same time and no lock is held
  during the lookup.
* **E-mail:** one message, only to the account's own address, only when the
  automatic check verified it (not when the user did it by hand), at most
  :data:`EMAILS_PER_RECIPIENT` a day per address. The message holds the
  hostname and what is now possible, never the token.

Run by the ``celery beat`` schedule (task
:func:`apps.web.tasks.run_auto_verify`, every 5 minutes).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Dict, Optional

from django.conf import settings
from django.core.mail import EmailMessage
from django.db.models import F
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from apps.core import ratelimit
from apps.scans import verification
from apps.scans.models import DomainVerification
from scanners.registry import scanners

from .models import AutoVerify

logger = logging.getLogger("apps.web.autoverify")

#: Minutes to wait before check 1, 2, 3, ...; the last value repeats.
DELAYS_MINUTES = [5, 10, 15, 30, 60, 120, 240, 480, 720]
WINDOW = timedelta(days=7)
BATCH_SIZE = 100
EMAILS_PER_RECIPIENT = 10


def delay(attempt: int) -> timedelta:
    """Wait before check number ``attempt + 1`` (``attempt`` checks done)."""
    return timedelta(minutes=DELAYS_MINUTES[min(attempt, len(DELAYS_MINUTES) - 1)])


def operator_for(user) -> str:
    return f"auto:{user.get_username()}"


def schedule(row: DomainVerification, now: Optional[datetime] = None) -> Optional[AutoVerify]:
    """(Re)start the automatic checks for a pending verification row."""
    if row is None or row.is_verified:
        return None
    now = now or timezone.now()
    auto, _ = AutoVerify.objects.update_or_create(
        verification=row,
        defaults={"started_at": now, "attempts": 0, "next_check_at": now + delay(0),
                  "finished_at": None, "outcome": AutoVerify.Outcome.PENDING},
    )
    return auto


def _finish(auto: AutoVerify, outcome: str, now: datetime) -> None:
    AutoVerify.objects.filter(pk=auto.pk, finished_at__isnull=True).update(
        outcome=outcome, finished_at=now, next_check_at=None)


def run_due(now: Optional[datetime] = None) -> Dict[str, int]:
    """Check every pending verification whose time has come."""
    now = now or timezone.now()
    counts = {"checked": 0, "verified": 0, "expired": 0}
    due = (AutoVerify.objects.filter(finished_at__isnull=True, next_check_at__lte=now)
           .select_related("verification__user").order_by("next_check_at")[:BATCH_SIZE])
    for auto in due:
        row = auto.verification
        user = row.user
        if row.is_verified:  # verified by hand (or by the CLI) in the meantime
            _finish(auto, AutoVerify.Outcome.VERIFIED_BY_HAND, now)
            continue
        if not user.is_active:
            _finish(auto, AutoVerify.Outcome.STOPPED, now)
            continue
        if now >= auto.started_at + WINDOW:
            _finish(auto, AutoVerify.Outcome.EXPIRED, now)
            counts["expired"] += 1
            continue
        claimed = AutoVerify.objects.filter(
            pk=auto.pk, finished_at__isnull=True, next_check_at=auto.next_check_at,
        ).update(attempts=F("attempts") + 1, next_check_at=now + delay(auto.attempts + 1))
        if not claimed:  # another tick took it, or the user restarted it
            continue
        result = verification.check(row, operator=operator_for(user),
                                    audit_unchanged_failures=False)
        counts["checked"] += 1
        if result.ok:
            _finish(auto, AutoVerify.Outcome.VERIFIED, now)
            counts["verified"] += 1
            _notify(row)
    return counts


def _notify(row: DomainVerification) -> None:
    user = row.user
    recipient = (user.email or "").strip()
    if not recipient:
        return
    limit = int(getattr(settings, "AUTO_VERIFY_EMAILS_PER_RECIPIENT", EMAILS_PER_RECIPIENT))
    if not ratelimit.hit("verified-recipient", recipient.lower(), limit=limit, window=86400):
        logger.info("verified e-mail for %s not sent: daily limit", row.hostname)
        return
    base = (getattr(settings, "WEB_BASE_URL", "") or "").rstrip("/")
    path = reverse("web:domain-detail", args=[row.hostname])
    context = {
        "user": user.get_username(),
        "hostname": row.hostname,
        "active_scanners": sorted(cls.name for cls in scanners.all()
                                  if getattr(cls, "is_active", False)),
        "link": f"{base}{path}" if base else "",
    }
    message = EmailMessage(
        subject=f"{row.hostname} is verified (Mercury Ward)",
        body=render_to_string("web/email/verified.txt", context),
        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", None),
        to=[recipient],
    )
    try:
        message.send(fail_silently=False)
    except Exception as exc:  # noqa: BLE001 - the verification itself stands
        logger.warning("verified e-mail for %s failed: %s", row.hostname, type(exc).__name__)
        return
    logger.info("verified e-mail sent for %s", row.hostname)
