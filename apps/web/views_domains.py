"""W-02: domains, quick passive check and the ownership verification panel.

Principle (verification-easing plan): value first, verification later and
optional. Adding a domain needs no proof; passive security and privacy checks
run straight away. Only the active checks need the DNS TXT record, and the
panel makes that as easy as possible: provider-specific steps, copy buttons,
plain error messages and a "send to my web person" e-mail.

Rules kept here:

* Every page and action is scoped to ``request.user``: another user's domain
  is a 404, whatever its hostname.
* The token is shown once, on the page right after it was created or
  replaced (a one-shot flag in the session holds only the row id, never the
  token). Afterwards only the record name is shown; "Get a new code" replaces
  the token. Pages showing it are ``Cache-Control: no-store``.
* The web-person e-mail goes only to the address typed in the form, is
  rate-limited and states who asked and what the record allows.
* All state changes are POST with CSRF; the DNS check, the e-mail and the
  quick check are rate-limited. Since W-05 the counters are shared by all
  processes (Redis), and every scan also counts against the per-user,
  per-target and per-IP limits of :mod:`apps.core.ratelimit`.
"""

from __future__ import annotations

import logging

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.core import ratelimit
from apps.core.clientip import client_ip
from apps.scans import verification
from apps.scans.models import DomainVerification, Scan, Target
from reports.business import LIGHTS
from scanners.registry import scanners

from . import domains as dom
from . import autoverify, monitoring, views_scans
from . import checks as website_checks
from .models import AutoVerify, Domain, Monitor, WebsiteCheck

logger = logging.getLogger("apps.web.domains")

MAX_DOMAINS_PER_USER = 20
_SESSION_SHOW_TOKEN = "web_show_token_for"

#: Plain-English text for every verification outcome (no token, no jargon).
VERIFY_MESSAGES = {
    verification.OK: ("success", "Verified. Deeper checks are now available for {host}."),
    verification.RECORD_MISSING: (
        "error", "We can't see the record yet. DNS changes usually appear within an hour, "
                 "sometimes longer. Check that the name is exactly as shown, then try again."),
    verification.TOKEN_MISMATCH: (
        "error", "We found a record at that name, but the value does not match. Copy the whole "
                 "value, starting with mw-verify=, and make sure it is your newest code."),
    verification.DNS_ERROR: (
        "error", "We couldn't check the record just now. Please try again in a few minutes."),
    verification.NOT_PUBLIC: (
        "error", "{host} does not point to a public website, so it cannot be verified."),
    verification.NOT_REQUESTED: ("error", "Start the verification first."),
}


class AddDomainForm(forms.Form):
    hostname = forms.CharField(
        label="Website address", max_length=300,
        error_messages={"required": "Please enter a website address such as example.co.uk."},
        widget=forms.TextInput(attrs={"placeholder": "example.co.uk", "autocomplete": "off",
                                      "spellcheck": "false", "autocapitalize": "none"}),
    )

    def clean_hostname(self):
        try:
            return dom.clean_hostname(self.cleaned_data["hostname"])
        except dom.DomainError as exc:
            raise forms.ValidationError(str(exc)) from None


class WebPersonForm(forms.Form):
    email = forms.EmailField(
        label="Their e-mail address", max_length=254,
        widget=forms.EmailInput(attrs={"placeholder": "name@your-web-agency.co.uk",
                                       "autocomplete": "email"}),
    )


class MonitorForm(forms.Form):
    frequency = forms.ChoiceField(label="Check automatically",
                                  choices=Monitor.Frequency.choices)


def _user_domain(request, hostname: str) -> Domain:
    return get_object_or_404(Domain, user=request.user, hostname=hostname)


def _detail_url(domain: Domain) -> str:
    return reverse("web:domain-detail", args=[domain.hostname])


def _rate_limited(request, text: str):
    messages.error(request, text)


# ---------------------------------------------------------------------------
# List and add
# ---------------------------------------------------------------------------

@login_required
def domain_list(request):
    form = AddDomainForm()
    if request.method == "POST":
        form = AddDomainForm(request.POST)
        if Domain.objects.filter(user=request.user).count() >= MAX_DOMAINS_PER_USER:
            messages.error(request, f"You can add up to {MAX_DOMAINS_PER_USER} domains.")
            return redirect("web:domains")
        if not ratelimit.hit("add-domain", request.user.pk, limit=30, window=3600):
            _rate_limited(request, "Too many attempts. Please try again later.")
            return redirect("web:domains")
        if form.is_valid():
            host = form.cleaned_data["hostname"]
            try:
                domain, created = Domain.objects.get_or_create(user=request.user, hostname=host)
            except IntegrityError:
                domain, created = Domain.objects.get(user=request.user, hostname=host), False
            if created:
                messages.success(request, f'{host} added. Press "Check now" to check it.')
            return redirect(_detail_url(domain))
    rows = list(Domain.objects.filter(user=request.user))
    verified = set(DomainVerification.objects.filter(
        user=request.user, hostname__in=[d.hostname for d in rows], verified_at__isnull=False,
    ).values_list("hostname", flat=True))
    latest = {}
    for check in WebsiteCheck.objects.filter(user=request.user).order_by("-started_at")[:200]:
        latest.setdefault(check.hostname, check)
    items = []
    for d in rows:
        check = latest.get(d.hostname)
        items.append({"domain": d, "verified": d.hostname in verified, "check": check,
                      "result": (website_checks.result(check, with_findings=False)
                                 if check else None)})
    running = any(i["result"] and not i["result"].progress.finished for i in items)
    status = 200 if request.method == "GET" or form.is_valid() else 400
    return render(request, "web/domains.html",
                  {"active": "domains", "form": form, "items": items,
                   "max_domains": MAX_DOMAINS_PER_USER,
                   "refresh_seconds": views_scans.REFRESH_SECONDS if running else None},
                  status=status)


# ---------------------------------------------------------------------------
# Detail
# ---------------------------------------------------------------------------

@never_cache
@login_required
def domain_detail(request, hostname):
    domain = _user_domain(request, hostname)
    row = DomainVerification.objects.filter(user=request.user, hostname=domain.hostname).first()
    show_token = bool(row) and request.session.get(_SESSION_SHOW_TOKEN) == row.pk
    if show_token:
        del request.session[_SESSION_SHOW_TOKEN]  # shown once
    provider = None
    # live.js polls this page only for the check list; skip the DNS lookup then.
    live_poll = request.headers.get("X-Requested-With") == "live"
    if row is not None and not row.is_verified and not live_poll:
        provider = dom.detect_provider(domain.hostname)
    zone = provider.zone if provider else ""
    scans = list(Scan.objects.filter(
        user=request.user, target__kind=Target.Kind.DOMAIN, target__value=domain.hostname,
    ).order_by("-created_at")[:20])
    active = sorted(cls.name for cls in scanners.all() if getattr(cls, "is_active", False))
    names = {cls.slug: cls.name for cls in scanners.all()}
    for scan in scans:
        scan.display_name = names.get(scan.scanner, scan.scanner)
    recent = list(WebsiteCheck.objects.filter(user=request.user, hostname=domain.hostname)
                  .order_by("-started_at")[:6])
    latest = recent[0] if recent else None
    latest_result = website_checks.result(latest, with_findings=False) if latest else None
    earlier = [{"check": c, "result": website_checks.result(c, with_findings=False)}
               for c in recent[1:]]
    auto = AutoVerify.objects.filter(verification=row).first() if row is not None else None
    monitor = Monitor.objects.filter(domain=domain).first()
    monitor_runs = list(monitor.runs.all()[:5]) if monitor else []
    for run in monitor_runs:
        run.light_headline = LIGHTS.get(run.light, {}).get("headline", "")
    context = {
        "active": "domains",
        "domain": domain,
        "auto_verify": auto,
        "auto_verify_until": auto.started_at + autoverify.WINDOW if auto else None,
        "monitor": monitor,
        "monitor_runs": monitor_runs,
        "monitor_form": MonitorForm(initial={
            "frequency": monitor.frequency if monitor else Monitor.Frequency.OFF}),
        "verification": row,
        "show_token": show_token,
        "token_value": verification.txt_record_value(row.token) if show_token else "",
        "record_name": verification.txt_record_name(domain.hostname),
        "short_name": dom.relative_record_name(domain.hostname, zone),
        "provider": provider.provider if provider else None,
        "generic_steps": dom.GENERIC_STEPS,
        "scans": scans,
        "latest": latest,
        "latest_result": latest_result,
        "earlier": earlier,
        "refresh_seconds": (views_scans.REFRESH_SECONDS if (
            (latest_result and not latest_result.progress.finished) or any(
                s.status in (Scan.Status.QUEUED, Scan.Status.RUNNING) for s in scans))
            else None),
        "passive_count": len(dom.passive_domain_scanners()),
        "active_scanners": active,
        "web_person_form": WebPersonForm(),
        "checks": views_scans.scanner_options(request.user, domain.hostname),
    }
    return render(request, "web/domain_detail.html", context)


# ---------------------------------------------------------------------------
# Actions (POST only)
# ---------------------------------------------------------------------------

@require_POST
@login_required
def quick_check(request, hostname):
    domain = _user_domain(request, hostname)
    if not (ratelimit.hit("quick", request.user.pk, domain.hostname, limit=1, window=600)
            and ratelimit.hit("quick-user", request.user.pk, limit=10, window=3600)):
        _rate_limited(request, "This website was checked a few minutes ago. "
                               "Please wait a few minutes before starting another.")
        return redirect(_detail_url(domain))
    wanted = [slug for slug in dom.passive_domain_scanners()
              if slug not in dom._busy_scanners(request.user, domain.hostname)]
    if wanted:
        refused = ratelimit.allow_scans(user_id=request.user.pk, hostname=domain.hostname,
                                        ip=client_ip(request), amount=len(wanted))
        if refused:
            _rate_limited(request, ratelimit.SCAN_LIMIT_MESSAGES[refused])
            return redirect(_detail_url(domain))
    result = dom.start_quick_check(request.user, domain.hostname)
    check = website_checks.create(request.user, domain.hostname, result.scans)
    if check is not None:
        # W-08: one result page for the whole check; it updates by itself.
        return redirect("web:check-detail", check_id=check.id)
    running = website_checks.latest_running(request.user, domain.hostname)
    if result.already_running:
        messages.info(request, "A check of this website is already running.")
        if running is not None:
            return redirect("web:check-detail", check_id=running.id)
    if result.refused and not result.started:
        messages.error(request, "The check could not be started. Please try again later.")
    return redirect(_detail_url(domain))


@require_POST
@login_required
def verify_start(request, hostname):
    domain = _user_domain(request, hostname)
    existing = DomainVerification.objects.filter(user=request.user,
                                                 hostname=domain.hostname).exists()
    row = verification.request_verification(request.user, domain.hostname)
    if not existing:
        request.session[_SESSION_SHOW_TOKEN] = row.pk
        autoverify.schedule(row)
    return redirect(_detail_url(domain) + "#verify")


@require_POST
@login_required
def verify_rotate(request, hostname):
    domain = _user_domain(request, hostname)
    if not ratelimit.hit("rotate", request.user.pk, limit=10, window=3600):
        _rate_limited(request, "Too many new codes requested. Please try again later.")
        return redirect(_detail_url(domain) + "#verify")
    try:
        row = verification.rotate_token(request.user, domain.hostname)
    except DomainVerification.DoesNotExist:
        row = verification.request_verification(request.user, domain.hostname)
    request.session[_SESSION_SHOW_TOKEN] = row.pk
    autoverify.schedule(row)
    messages.info(request, "Here is your new code. The old one no longer works; update the "
                           "DNS record with the new value.")
    return redirect(_detail_url(domain) + "#verify")


@require_POST
@login_required
def verify_check(request, hostname):
    domain = _user_domain(request, hostname)
    if not ratelimit.hit("check", request.user.pk, limit=20, window=600):
        _rate_limited(request, "Too many checks in a short time. Please wait a few minutes.")
        return redirect(_detail_url(domain) + "#verify")
    result = verification.verify(request.user, domain.hostname)
    if not result.ok:  # W-07: keep looking for the record automatically
        autoverify.schedule(DomainVerification.objects.filter(
            user=request.user, hostname=domain.hostname).first())
    level, text = VERIFY_MESSAGES.get(result.reason, VERIFY_MESSAGES[verification.DNS_ERROR])
    getattr(messages, level)(request, text.format(host=domain.hostname))
    return redirect(_detail_url(domain) + "#verify")


@require_POST
@login_required
def send_web_person(request, hostname):
    domain = _user_domain(request, hostname)
    row = DomainVerification.objects.filter(user=request.user, hostname=domain.hostname).first()
    if row is None:
        messages.error(request, "Start the verification first.")
        return redirect(_detail_url(domain) + "#verify")
    form = WebPersonForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Please enter a valid e-mail address.")
        return redirect(_detail_url(domain) + "#verify")
    recipient = form.cleaned_data["email"]
    # Per account, per account and domain, and per recipient address across
    # all accounts (W-05), so one mailbox cannot be flooded by many accounts.
    # One message for every case: it must not reveal whether others have
    # written to that address.
    refused = ratelimit.consume([
        ratelimit.Rule("mail-user", (request.user.pk,), 5, 86400),
        ratelimit.Rule("mail-host", (request.user.pk, domain.hostname), 3, 86400),
        ratelimit.Rule("mail-recipient", (recipient,),
                       int(getattr(settings, "WEB_MAIL_LIMIT_PER_RECIPIENT", 3)), 86400),
    ])
    if refused:
        _rate_limited(request, "You have sent the maximum number of e-mails for today.")
        return redirect(_detail_url(domain) + "#verify")
    zone = dom.detect_provider(domain.hostname).zone
    try:
        dom.send_web_person_email(user=request.user, hostname=domain.hostname, token=row.token,
                                  recipient=recipient, zone=zone)
    except Exception as exc:  # SMTP down, bad configuration, ...
        logger.warning("web-person e-mail for %s failed: %s", domain.hostname,
                       type(exc).__name__)
        messages.error(request, "The e-mail could not be sent. Please try again later.")
        return redirect(_detail_url(domain) + "#verify")
    autoverify.schedule(row)
    messages.success(request, "E-mail sent. We will not send it to anyone else.")
    return redirect(_detail_url(domain) + "#verify")


@require_POST
@login_required
def monitor_set(request, hostname):
    """Switch weekly / monthly monitoring on or off (W-06, :mod:`.monitoring`)."""
    domain = _user_domain(request, hostname)
    form = MonitorForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Please choose how often to repeat the check.")
        return redirect(_detail_url(domain) + "#monitoring")
    monitor = monitoring.set_frequency(domain, form.cleaned_data["frequency"])
    if monitor.frequency == Monitor.Frequency.OFF:
        messages.info(request, f"Monitoring of {domain.hostname} is off.")
    else:
        messages.success(request, f"Monitoring of {domain.hostname} is on "
                                  f"({monitor.get_frequency_display().lower()}).")
    return redirect(_detail_url(domain) + "#monitoring")


@require_POST
@login_required
def domain_remove(request, hostname):
    domain = _user_domain(request, hostname)
    host = domain.hostname
    domain.delete()
    messages.info(request, f"{host} removed from your list. Past scans and any ownership "
                           "verification are kept.")
    return redirect("web:domains")
