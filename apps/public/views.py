"""Pages of the public check (no account needed).

* ``/check/``: the form (GET) and its submission (POST, CSRF-protected).
* ``/check/sent/``: "check your inbox" (also shown to bots that fill the
  honeypot, so they learn nothing).
* ``/check/confirm/<token>/``: GET shows a button, POST uses the link and
  starts the checks. The link is never used by a GET, so a mail filter that
  opens links to scan them cannot start a check.
* ``/check/started/``: "the checks are running, the result comes by e-mail".
* ``/privacy/``: the privacy notice (draft).

Logged-in users keep their dashboard at ``/``; these pages are separate.
"""

from __future__ import annotations

from django.conf import settings
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from apps.core.clientip import client_ip

from . import service, tokens
from .forms import PublicCheckForm


def _context(**extra):
    return {"confirmation_hours": tokens.confirmation_hours(),
            "require_confirmation": service.require_confirmation(), **extra}


@never_cache
@require_http_methods(["GET", "POST"])
def check(request):
    if request.method == "GET":
        return render(request, "public/check.html", _context(form=PublicCheckForm()))
    form = PublicCheckForm(request.POST)
    if form.is_bot():
        return redirect("public:sent")
    ip = client_ip(request)
    refused = service.form_attempt_allowed(ip)
    if refused:
        # An unbound copy: rendering the bound form would validate it (DNS lookups).
        form = PublicCheckForm(initial={name: request.POST.get(name, "")
                                        for name in ("email", "full_name", "company", "domain")})
        return render(request, "public/check.html",
                      _context(form=form, refused=service.LIMIT_MESSAGES[refused]), status=429)
    if not form.is_valid():
        return render(request, "public/check.html", _context(form=form), status=400)
    outcome = service.submit(form.cleaned_data, ip=ip)
    if outcome.refused:
        status = 503 if outcome.refused in ("mail", "not-configured", "unavailable") else 429
        return render(request, "public/check.html",
                      _context(form=form, refused=outcome.message), status=status)
    if service.require_confirmation():
        return redirect("public:sent")
    return redirect("public:started")


def sent(request):
    return render(request, "public/sent.html", _context())


def started(request):
    return render(request, "public/started.html",
                  _context(timeout_minutes=service.timeout_minutes()))


@never_cache
@require_http_methods(["GET", "POST"])
def confirm(request, token):
    try:
        req = tokens.lookup(token)
    except tokens.InvalidToken:
        return render(request, "public/confirm_invalid.html", _context(), status=404)
    if request.method == "GET":
        return render(request, "public/confirm.html", _context(hostname=req.hostname))
    try:
        outcome = service.confirm(token, ip=client_ip(request))
    except tokens.InvalidToken:
        return render(request, "public/confirm_invalid.html", _context(), status=404)
    if outcome.refused:
        return render(request, "public/confirm.html",
                      _context(hostname=req.hostname, refused=outcome.message), status=429)
    return redirect("public:started")


def privacy(request):
    return render(request, "public/privacy.html", _context(
        unconfirmed_days=getattr(settings, "PUBLIC_UNCONFIRMED_RETENTION_DAYS", 7),
        scan_days=getattr(settings, "SCAN_RETENTION_DAYS", 90),
        lead_days=getattr(settings, "PUBLIC_LEAD_RETENTION_DAYS", 365),
        session_hours=settings.SESSION_COOKIE_AGE // 3600,
        contact_email=getattr(settings, "PUBLIC_PRIVACY_CONTACT_EMAIL", ""),
    ))
