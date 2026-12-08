"""The public check: submit, confirm, start passive checks, send the result.

Flow::

    form (POST /check/) --submit()--> PublicScanRequest "pending" + confirmation e-mail
    link (POST /check/confirm/<token>/) --confirm()--> "scanning", lead (if consent),
        every passive scanner started through the policy gate and audit log
    worker: watch task / maintenance --finalize()--> one e-mail ("reported" or
        "nothing_ran"), lead notice

Safety rules kept here:

* **Passive only, three areas.** Only registered scanners with
  ``is_active = False`` that take a domain and belong to one of the free
  check's three areas (:data:`apps.public.scope.FREE_SCANNERS`) are started; :func:`start_scan` refuses an active scanner
  even if asked for one, and ``assert_scan_allowed`` (user ``None``) refuses
  every active scanner in the API path and again in the worker.
* **No account.** ``Scan.user`` is ``None``; the operator in the audit log is
  ``public:<request id>`` (never the e-mail address or the IP address).
* **Public targets only.** The hostname is checked on the form and again
  right before the checks start (:mod:`apps.public.hostnames`).
* **Limits.** Per client IP, per e-mail address and per hostname
  (:mod:`apps.core.ratelimit`, hashed keys; the IP address is not stored) for
  requests and confirmation e-mails, plus the shared per-target and per-IP
  scan limits when the checks start.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import List, Optional

from django.conf import settings
from django.utils import timezone

from apps.core import ratelimit
from apps.scans.models import AuditLog, Scan, Target
from apps.scans.policy import ScanNotAllowed, assert_scan_allowed, scanner_available
from apps.scans.tasks import enqueue_scan
from scanners.base import ScannerValidationError
from scanners.registry import scanners

from . import emails, scope, tokens
from .forms import CONSENT_VERSION
from .hostnames import HostnameRefused, clean_public_hostname
from .links import site_url
from .models import PublicLead, PublicScanRequest

logger = logging.getLogger("apps.public")

MAX_SEND_ATTEMPTS = 3

# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


def _int(name: str, default: int) -> int:
    return int(getattr(settings, name, default))


def require_confirmation() -> bool:
    return bool(getattr(settings, "PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION", True))


def timeout_minutes() -> int:
    return _int("PUBLIC_SCAN_TIMEOUT_MINUTES", 30)


def operator(req: PublicScanRequest) -> str:
    return f"public:{req.pk}"


def passive_slugs() -> List[str]:
    """The free check's scanners: passive, take a domain, can run here.

    Only the three areas of :mod:`apps.public.scope` (secure connection,
    protection against fake e-mails, cookies and consent). Browser scanners
    are left out while BROWSER_SCANS is "off", so a visitor's report is not
    filled with checks that could never run; the report then says which part
    was not checked.
    """
    return sorted(
        cls.slug for cls in scanners.all()
        if cls.slug in scope.FREE_SCANNERS
        and not getattr(cls, "is_active", False) and "domain" in getattr(cls, "target_kinds", ())
        and scanner_available(cls)
    )


# --------------------------------------------------------------------------- #
# Limits
# --------------------------------------------------------------------------- #

LIMIT_MESSAGES = {
    "public-form-ip": "Too many attempts from your network. Please try again in an hour.",
    "public-ip": "Several checks have been requested from your network recently. "
                 "Please try again in an hour.",
    "public-email": "Several checks have been requested for this e-mail address today. "
                    "Please try again tomorrow.",
    "public-target": "This website has been checked several times today. "
                     "Please try again tomorrow.",
    "scan-target": ratelimit.SCAN_LIMIT_MESSAGES["scan-target"],
    "scan-ip": ratelimit.SCAN_LIMIT_MESSAGES["scan-ip"],
    ratelimit.UNAVAILABLE: "Checks cannot be requested right now. Please try again in a few "
                           "minutes.",
    "mail": "We could not send the confirmation e-mail. Please check the address and try "
            "again later.",
    "not-configured": "The website check is not available at the moment. Please try again "
                      "later.",
}


def form_attempt_allowed(ip: str) -> Optional[str]:
    """Every POST of the form counts here, valid or not (before any DNS lookup)."""
    ok = ratelimit.hit("public-form-ip", ip, limit=_int("PUBLIC_FORM_LIMIT_PER_IP", 30),
                       window=3600)
    return None if ok else "public-form-ip"


def _request_rules(*, ip: str, email: str, hostname: str) -> List[ratelimit.Rule]:
    """Requests (and so confirmation e-mails) per IP an hour, per address and per site a day."""
    return [
        ratelimit.Rule("public-ip", (ip,), _int("PUBLIC_LIMIT_PER_IP", 5), 3600),
        ratelimit.Rule("public-email", (email,), _int("PUBLIC_LIMIT_PER_EMAIL", 5), 86400),
        ratelimit.Rule("public-target", (hostname,), _int("PUBLIC_LIMIT_PER_TARGET", 10), 86400),
    ]


def _scan_rules(*, ip: str, hostname: str) -> List[ratelimit.Rule]:
    """The shared per-target and per-IP scan limits (the per-account one has no account)."""
    return [rule for rule in ratelimit.scan_rules(user_id=None, hostname=hostname, ip=ip)
            if rule.bucket != "scan-user"]


def _audit_rejected(hostname: str, detail: str, *, scanner: str = "", req=None) -> None:
    AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value=hostname, scanner=scanner,
                    operator=operator(req) if req is not None else "public:form",
                    detail=f"public: {detail}")


# --------------------------------------------------------------------------- #
# Submit and confirm
# --------------------------------------------------------------------------- #

@dataclass
class Outcome:
    request: Optional[PublicScanRequest] = None
    refused: str = ""
    started: List[str] = field(default_factory=list)

    @property
    def message(self) -> str:
        return LIMIT_MESSAGES.get(self.refused, "")


def submit(data: dict, *, ip: str) -> Outcome:
    """Handle a valid form: limits, the request row, then the e-mail (or the checks)."""
    hostname, email = data["domain"], data["email"]
    if require_confirmation() and not site_url():
        logger.error("public check: PUBLIC_SITE_URL is not set or not allowed; no link can be sent")
        return Outcome(refused="not-configured")
    refused = ratelimit.consume(_request_rules(ip=ip, email=email, hostname=hostname))
    if refused:
        _audit_rejected(hostname, f"request limit ({refused})")
        return Outcome(refused=refused)
    if not require_confirmation():
        refused = ratelimit.consume(_scan_rules(ip=ip, hostname=hostname),
                                    amount=len(passive_slugs()))
        if refused:
            _audit_rejected(hostname, f"scan limit ({refused})")
            return Outcome(refused=refused)

    now = timezone.now()
    req = PublicScanRequest.objects.create(
        email=email, full_name=data.get("full_name", ""), company=data.get("company", ""),
        hostname=hostname, consent_version=CONSENT_VERSION, authorised_at=now,
        contact_consent=bool(data.get("contact")),
        contact_consent_at=now if data.get("contact") else None,
    )
    if not require_confirmation():
        PublicScanRequest.objects.filter(pk=req.pk).update(
            status=PublicScanRequest.Status.SCANNING, confirmed_at=now)
        req.refresh_from_db()
        return Outcome(request=req, started=_after_confirmation(req))

    token = tokens.issue(req)
    try:
        emails.confirmation_message(req, token).send(fail_silently=False)
    except Exception as exc:  # noqa: BLE001 - the backend's error types vary
        logger.warning("public check: confirmation e-mail failed (%s)", type(exc).__name__)
        req.delete()
        return Outcome(refused="mail")
    logger.info("public check %s requested for %s", req.pk, hostname)
    return Outcome(request=req)


def confirm(token: str, *, ip: str) -> Outcome:
    """Use a confirmation link: limits, then the checks. Raises :class:`tokens.InvalidToken`."""
    req = tokens.lookup(token)
    refused = ratelimit.consume(_scan_rules(ip=ip, hostname=req.hostname),
                                amount=len(passive_slugs()))
    if refused:
        _audit_rejected(req.hostname, f"scan limit ({refused})", req=req)
        return Outcome(request=req, refused=refused)
    req = tokens.consume(token)
    return Outcome(request=req, started=_after_confirmation(req))


def _after_confirmation(req: PublicScanRequest) -> List[str]:
    if req.contact_consent:
        PublicLead.objects.get_or_create(request=req, defaults={
            "email": req.email, "full_name": req.full_name, "company": req.company,
            "hostname": req.hostname, "consent_version": req.consent_version,
            "consented_at": req.contact_consent_at or req.created_at,
            "confirmed_at": req.confirmed_at or timezone.now(),
        })
    return start_checks(req)


# --------------------------------------------------------------------------- #
# Starting the checks
# --------------------------------------------------------------------------- #

def start_scan(req: PublicScanRequest, hostname: str, slug: str) -> Optional[Scan]:
    """One passive scanner on ``hostname`` for ``req``; ``None`` (audit-logged) if refused."""
    if not scanners.has(slug):
        _audit_rejected(hostname, "unknown scanner", scanner=slug, req=req)
        return None
    scanner = scanners.get(slug)()
    if getattr(scanner, "is_active", False):
        _audit_rejected(hostname, "active checks never run from the public form",
                        scanner=slug, req=req)
        return None
    if not scanner.supports(Target.Kind.DOMAIN):
        _audit_rejected(hostname, "scanner does not take a domain", scanner=slug, req=req)
        return None
    target = Target(kind=Target.Kind.DOMAIN, value=hostname, name=hostname)
    try:
        scanner.validate(target)
    except ScannerValidationError as exc:
        _audit_rejected(hostname, str(exc), scanner=slug, req=req)
        return None
    saved, _ = Target.objects.get_or_create(kind=Target.Kind.DOMAIN, value=hostname,
                                            defaults={"name": hostname})
    try:
        assert_scan_allowed(scanner, saved, None, recheck_dns=True)
    except ScanNotAllowed as exc:
        _audit_rejected(hostname, str(exc), scanner=slug, req=req)
        return None
    scan = Scan.objects.create(target=saved, scanner=slug, user=None,
                               requested_by=operator(req)[:255])
    AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=scan)
    req.scans.add(scan)
    try:
        enqueue_scan(scan)
    except Exception:  # broker down: enqueue_scan marked the scan failed
        logger.warning("public check %s: %s could not be queued", req.pk, slug)
    return scan


def start_checks(req: PublicScanRequest) -> List[str]:
    """Start every passive scanner for a confirmed request; schedule the result e-mail."""
    started: List[str] = []
    try:
        hostname = clean_public_hostname(req.hostname)
    except HostnameRefused as exc:
        _audit_rejected(req.hostname, str(exc), req=req)
        hostname = ""
    if hostname:
        for slug in passive_slugs():
            if start_scan(req, hostname, slug) is not None:
                started.append(slug)
    PublicScanRequest.objects.filter(pk=req.pk).update(scans_started_at=timezone.now())
    from .tasks import schedule_watch

    schedule_watch(req.pk, immediately=not started)
    return started


# --------------------------------------------------------------------------- #
# The result e-mail
# --------------------------------------------------------------------------- #

def is_due(req: PublicScanRequest, now=None) -> bool:
    """Every scan finished, or the time limit is over."""
    now = now or timezone.now()
    started = req.scans_started_at or req.confirmed_at or req.created_at
    if started and now - started >= timedelta(minutes=timeout_minutes()):
        return True
    return not req.scans.exclude(status__in=[Scan.Status.SUCCEEDED, Scan.Status.FAILED]).exists()


def finalize(request_id) -> str:
    """Send the one result e-mail of a request (idempotent).

    Claims the request (``scanning -> sending``, one conditional UPDATE), so
    the watch task and the maintenance task can never both send. A sending
    error puts it back to ``scanning`` for a later try (maintenance), at most
    :data:`MAX_SEND_ATTEMPTS` times.
    """
    S = PublicScanRequest.Status
    if not PublicScanRequest.objects.filter(pk=request_id, status=S.SCANNING).update(
            status=S.SENDING):
        return "skipped"
    req = PublicScanRequest.objects.get(pk=request_id)
    scans = list(req.scans.select_related("target").all())
    succeeded = [scan for scan in scans if scan.status == Scan.Status.SUCCEEDED]
    try:
        if succeeded:
            from reports import combined_summary, render_combined_report
            from reports.combined import plain_coverage

            free_check = scope.free_check_context(scan.scanner for scan in scans)
            summary = combined_summary(scans, free_check)
            message = emails.report_message(
                req, summary,
                render_combined_report(scans, "business", "pdf", free_check=free_check),
                render_combined_report(scans, "technical", "pdf", free_check=free_check),
                coverage=plain_coverage(scans, free_check), free_check=free_check)
            final, light = S.REPORTED, summary["light"]
        else:
            message, final, light = emails.nothing_ran_message(req), S.NOTHING_RAN, ""
        message.send(fail_silently=False)
    except Exception as exc:  # noqa: BLE001 - recorded on the row, retried by maintenance
        attempts = req.send_attempts + 1
        status = S.SEND_FAILED if attempts >= MAX_SEND_ATTEMPTS else S.SCANNING
        PublicScanRequest.objects.filter(pk=req.pk).update(status=status, send_attempts=attempts)
        logger.warning("public check %s: result e-mail failed (%s), attempt %d", req.pk,
                       type(exc).__name__, attempts)
        return "failed"
    now = timezone.now()
    PublicScanRequest.objects.filter(pk=req.pk).update(
        status=final, light=light, finished_at=now, send_attempts=req.send_attempts + 1)
    logger.info("public check %s: result e-mail sent (%s)", req.pk, final)
    _update_lead(req.pk, light)
    return final


def _update_lead(request_id, light: str) -> None:
    lead = PublicLead.objects.filter(request_id=request_id).first()
    if lead is None:
        return
    lead.light = light
    lead.save(update_fields=["light"])
    to = str(getattr(settings, "PUBLIC_LEADS_NOTIFY_EMAIL", "") or "").strip()
    if not to or lead.notified_at is not None:
        return
    try:
        emails.lead_notice_message(lead, to).send(fail_silently=False)
    except Exception as exc:  # noqa: BLE001 - the customer's e-mail is already sent
        logger.warning("public check %s: lead notice failed (%s)", request_id, type(exc).__name__)
        return
    PublicLead.objects.filter(pk=lead.pk).update(notified_at=timezone.now())

