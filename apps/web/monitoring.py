"""Continuous monitoring (W-06): weekly or monthly passive checks and an e-mail summary.

How a run works (task :func:`apps.web.tasks.run_monitoring`, every 15
minutes from the ``celery beat`` schedule):

1. **Finish runs.** A run whose scans have all ended (or that is older than
   ``MONITOR_RUN_TIMEOUT_MINUTES``) gets its summary: one e-mail per run to
   the account's own e-mail address.
2. **Start due runs.** For every monitor whose ``next_run_at`` has passed,
   the same passive checks as the quick check are started with
   :func:`apps.web.domains.start_quick_check`, so the policy gate, the audit
   log (operator ``monitor:<name>``) and the per-user and per-target scan
   limits apply exactly as for a click. The IP limit does not apply (there
   is no client). The monitor row is locked (``SELECT ... FOR UPDATE SKIP
   LOCKED``) and moved to its next date in the same transaction, so two beat
   ticks or two workers never start the same run twice.

Rules:

* **Passive only.** Active checks are never scheduled (V1 scope);
  :func:`due_scanners` refuses any active scanner even if one were
  registered as passive by mistake.
* **What the e-mail says** comes from the rule-based summary
  (:func:`reports.summary.build_summary`): traffic light, counts and the
  titles of new and resolved items from the explanation library, compared
  with the previous check of the same account, target and scanner. No
  scanner text (evidence, locations, URLs found on the site) goes into an
  e-mail.
* **Who gets it:** only the account's own e-mail address, at most
  ``MONITOR_EMAILS_PER_RECIPIENT`` summaries a day per address. An account
  without an address still gets the checks; the summary is shown on the
  website page only.
* Turning monitoring on does not let a user run checks more often than the
  chosen period: the first run is now only if the last one is older than
  the period.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from django.conf import settings
from django.core.mail import EmailMessage
from django.db import transaction
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from apps.core import ratelimit
from apps.scans.models import Scan
from reports.business import LIGHTS
from scanners.registry import scanners

from . import domains as dom
from . import checks as website_checks
from .models import Monitor, MonitorRun, WebsiteCheck

logger = logging.getLogger("apps.web.monitoring")

PERIODS = {
    Monitor.Frequency.WEEKLY: timedelta(days=7),
    Monitor.Frequency.MONTHLY: timedelta(days=30),
}
#: When the limits refuse a run, it is tried again this much later.
RETRY_AFTER = timedelta(hours=1)
#: At most this many monitors are started per tick (the rest wait 15 minutes).
BATCH_SIZE = 50
LIGHT_ORDER = ["red", "amber", "green"]
FINISHED = {Scan.Status.SUCCEEDED, Scan.Status.FAILED}


def operator_for(user) -> str:
    return f"monitor:{user.get_username()}"


# ---------------------------------------------------------------------------
# Turning monitoring on and off
# ---------------------------------------------------------------------------

def first_run_at(monitor: Monitor, now: datetime) -> Optional[datetime]:
    """When a monitor set to its current frequency should first run."""
    period = PERIODS.get(monitor.frequency)
    if period is None:
        return None
    if monitor.last_run_at and monitor.last_run_at + period > now:
        return monitor.last_run_at + period
    return now


def set_frequency(domain, frequency: str, now: Optional[datetime] = None) -> Monitor:
    if frequency not in Monitor.Frequency.values:
        raise ValueError(f"Unknown frequency {frequency!r}")
    now = now or timezone.now()
    monitor, _ = Monitor.objects.get_or_create(domain=domain)
    monitor.frequency = frequency
    monitor.next_run_at = first_run_at(monitor, now)
    monitor.save(update_fields=["frequency", "next_run_at", "updated_at"])
    return monitor


def next_after(monitor: Monitor, now: datetime) -> datetime:
    """The next date after a run: one period on from the planned date, never in the past."""
    period = PERIODS[monitor.frequency]
    planned = (monitor.next_run_at or now) + period
    return planned if planned > now else now + period


# ---------------------------------------------------------------------------
# Starting due runs
# ---------------------------------------------------------------------------

def due_scanners() -> List[str]:
    """The passive domain checks a run starts (never an active one)."""
    slugs = []
    for slug in dom.passive_domain_scanners():
        if getattr(scanners.get(slug), "is_active", False):
            continue
        slugs.append(slug)
    return slugs


def start_due(now: Optional[datetime] = None) -> int:
    """Start every monitor whose date has passed; return how many runs started."""
    now = now or timezone.now()
    started = 0
    ids = list(Monitor.objects.filter(frequency__in=list(PERIODS), next_run_at__lte=now)
               .order_by("next_run_at").values_list("pk", flat=True)[:BATCH_SIZE])
    for pk in ids:
        if _start_one(pk, now):
            started += 1
    return started


def _start_one(pk: int, now: datetime) -> bool:
    with transaction.atomic():
        monitor = (Monitor.objects.select_for_update(skip_locked=True, of=("self",))
                   .select_related("domain", "domain__user")
                   .filter(pk=pk, frequency__in=list(PERIODS), next_run_at__lte=now).first())
        if monitor is None:  # taken by another tick, or changed meanwhile
            return False
        user, hostname = monitor.domain.user, monitor.domain.hostname
        if not user.is_active:
            monitor.next_run_at = next_after(monitor, now)
            monitor.save(update_fields=["next_run_at", "updated_at"])
            return False

        busy = dom._busy_scanners(user, hostname)
        wanted = [slug for slug in due_scanners() if slug not in busy]
        if wanted:
            refused = ratelimit.allow_scans(user_id=user.pk, hostname=hostname, ip=None,
                                            amount=len(wanted))
            if refused:
                logger.info("monitor %s postponed: %s", monitor.pk, refused)
                monitor.next_run_at = now + RETRY_AFTER
                monitor.save(update_fields=["next_run_at", "updated_at"])
                return False

        run = MonitorRun.objects.create(monitor=monitor, started_at=now)
        result = dom.QuickCheckResult()
        if wanted:
            result = dom.start_quick_check(user, hostname, operator=operator_for(user))
        run.scans.set(result.scans)
        # W-08: the run's scans are also one website check in the interface.
        website_checks.create(user, hostname, result.scans,
                              source=WebsiteCheck.Source.SCHEDULED)
        if not result.scans:
            run.status = MonitorRun.Status.NOT_SENT
            run.finished_at = now
            if not wanted:
                run.note = "The checks were already running, so no new ones were started."
            else:
                run.note = "No check could be started."
            run.save(update_fields=["status", "finished_at", "note"])
        monitor.last_run_at = now
        monitor.next_run_at = next_after(monitor, now)
        monitor.save(update_fields=["last_run_at", "next_run_at", "updated_at"])
        logger.info("monitor %s started %d check(s)", monitor.pk, len(result.scans))
        return True


# ---------------------------------------------------------------------------
# Finishing runs: the summary e-mail
# ---------------------------------------------------------------------------

@dataclass
class Digest:
    light: str = ""
    headline: str = ""
    checked: int = 0
    failed: int = 0
    counts: Dict[str, int] = field(default_factory=dict)
    new: List[Dict] = field(default_factory=list)
    resolved: List[Dict] = field(default_factory=list)
    unchanged: int = 0
    compared: bool = False


def _merge(items: Dict[str, Dict], new_items) -> None:
    for item in new_items:
        key = item["code"] or item["title"]
        if key in items:
            items[key]["count"] += item["count"]
        else:
            items[key] = {"title": item["title"], "count": item["count"]}


def build_digest(scans) -> Digest:
    """Combine the rule-based summaries of a run's scans (safe fields only)."""
    from reports.summary import build_summary

    digest = Digest(counts={k: 0 for k in ["critical", "high", "medium", "low", "info", "total"]})
    lights = []
    new: Dict[str, Dict] = {}
    resolved: Dict[str, Dict] = {}
    for scan in scans:
        if scan.status != Scan.Status.SUCCEEDED:
            digest.failed += 1
            continue
        summary = build_summary(scan)
        digest.checked += 1
        lights.append(summary["light"])
        for key in digest.counts:
            digest.counts[key] += summary["counts"].get(key, 0)
        changes = summary["changes_since_last"]
        if changes is not None:
            digest.compared = True
            _merge(new, changes["new"])
            _merge(resolved, changes["resolved"])
            digest.unchanged += changes["unchanged_count"]
    if lights:
        digest.light = min(lights, key=LIGHT_ORDER.index)
        digest.headline = LIGHTS[digest.light]["headline"]
    digest.new = list(new.values())
    digest.resolved = list(resolved.values())
    return digest


def finish_runs(now: Optional[datetime] = None) -> int:
    """Send the summary of every run whose checks have ended; return how many finished."""
    now = now or timezone.now()
    timeout = timedelta(minutes=int(getattr(settings, "MONITOR_RUN_TIMEOUT_MINUTES", 180)))
    finished = 0
    runs = (MonitorRun.objects.filter(status=MonitorRun.Status.RUNNING)
            .select_related("monitor__domain__user").order_by("started_at")[:BATCH_SIZE])
    for run in runs:
        scans = list(run.scans.select_related("target"))
        open_scans = [s for s in scans if s.status not in FINISHED]
        if open_scans and run.started_at + timeout > now:
            continue
        with transaction.atomic():
            claimed = MonitorRun.objects.filter(pk=run.pk, status=MonitorRun.Status.RUNNING
                                                ).update(status=MonitorRun.Status.NOT_SENT,
                                                         finished_at=now)
            if not claimed:
                continue
        _send(run, scans, now)
        finished += 1
    return finished


def _send(run: MonitorRun, scans, now: datetime) -> None:
    monitor = run.monitor
    user = monitor.domain.user
    digest = build_digest(scans)
    run.status = MonitorRun.Status.NOT_SENT  # as claimed in finish_runs; SENT below
    run.light = digest.light
    run.finished_at = now
    recipient = (user.email or "").strip()
    if not recipient:
        run.note = "Your account has no e-mail address, so no summary was e-mailed."
    elif not ratelimit.hit("monitor-recipient", recipient.lower(),
                           limit=int(getattr(settings, "MONITOR_EMAILS_PER_RECIPIENT", 10)),
                           window=86400):
        run.note = "The daily limit of summary e-mails for your address was reached."
    else:
        try:
            _email(run, digest, recipient)
        except Exception as exc:  # noqa: BLE001 - shown as a plain note, logged by type
            logger.warning("monitor summary for run %s not sent: %s", run.pk,
                           type(exc).__name__)
            run.note = "The summary e-mail could not be sent."
        else:
            run.status = MonitorRun.Status.SENT
            run.note = ""
    run.save(update_fields=["status", "light", "finished_at", "note"])


def _email(run: MonitorRun, digest: Digest, recipient: str) -> None:
    monitor = run.monitor
    hostname = monitor.domain.hostname
    path = reverse("web:domain-detail", args=[hostname])
    base = (getattr(settings, "WEB_BASE_URL", "") or "").rstrip("/")
    context = {
        "user": monitor.domain.user.get_username(),
        "hostname": hostname,
        "period": "weekly" if monitor.frequency == Monitor.Frequency.WEEKLY else "monthly",
        "date": run.started_at,
        "digest": digest,
        "link": f"{base}{path}" if base else "",
    }
    status = digest.headline or "Checks could not run"
    message = EmailMessage(
        subject=f"Mercury Ward {context['period']} check of {hostname}: {status}",
        body=render_to_string("web/email/monitor_digest.txt", context),
        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", None),
        to=[recipient],
    )
    message.send(fail_silently=False)
    logger.info("monitor summary sent for run %s", run.pk)


def run(now: Optional[datetime] = None) -> Dict[str, int]:
    """One scheduler tick: finish ended runs first, then start due ones."""
    now = now or timezone.now()
    return {"finished": finish_runs(now), "started": start_due(now)}
