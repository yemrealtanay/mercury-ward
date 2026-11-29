"""W-01 skeleton views: login/logout, the dashboard and the menu pages.

Domains (W-02), Scans (W-03) and Reports (W-04) get their content in their own
tasks; for now each page explains what will appear there. Every page except
the login page needs a logged-in user.
"""

from __future__ import annotations

import logging

from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import render

from apps.scans.models import DomainVerification, Scan

from . import throttle

logger = logging.getLogger("apps.web.auth")


class LoginView(auth_views.LoginView):
    """Django's login view plus the failed-login limit in :mod:`throttle`.

    Django already rotates the session key on login and only follows a
    ``next`` URL on this site (``url_has_allowed_host_and_scheme``).
    Passwords are never logged.
    """

    template_name = "web/login.html"
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")
        if throttle.is_locked(username):
            logger.warning("web login refused: too many failed attempts for this username")
            context = self.get_context_data(form=self.get_form_class()(request), locked=True)
            return self.render_to_response(context, status=429)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        throttle.reset(form.data.get("username", ""))
        logger.info("web login: user %s", form.get_user().get_username())
        return super().form_valid(form)

    def form_invalid(self, form):
        count = throttle.record_failure(form.data.get("username", ""))
        logger.info("web login failed (%d of %d allowed)", count, throttle.max_failures())
        return super().form_invalid(form)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.setdefault("locked", False)
        context["lockout_minutes"] = max(1, throttle.lockout_seconds() // 60)
        return context


class LogoutView(auth_views.LogoutView):
    """POST only (Django 5): a link or an image on another site cannot log users out."""


@login_required
def home(request):
    user = request.user
    context = {
        "active": "home",
        "domain_count": DomainVerification.objects.filter(user=user).count(),
        "verified_count": DomainVerification.objects.filter(
            user=user, verified_at__isnull=False
        ).count(),
        "scan_count": Scan.objects.filter(user=user).count(),
    }
    return render(request, "web/home.html", context)


_PAGES = {
    "domains": {
        "title": "Domains",
        "lead": "Add your website and, if you want deeper checks, prove that it is yours.",
        "body": "Adding domains and the ownership check arrive in the next update. Until "
        "then, quick passive checks need no verification at all.",
    },
    "scans": {
        "title": "Scans",
        "lead": "Start a check and follow it while it runs.",
        "body": "Starting and viewing scans from this page arrives in an upcoming update.",
    },
    "reports": {
        "title": "Reports",
        "lead": "A plain-language report for owners and a technical one for your web team.",
        "body": "Reports become available here once the report builder is ready.",
    },
    "audit": {
        "title": "Audit log",
        "lead": "Every scan request, start, result and refusal is recorded.",
        "body": "Your audit history will be listed here in an upcoming update.",
    },
}


def _page_view(name: str):
    page = _PAGES[name]

    @login_required
    def view(request):
        return render(request, "web/placeholder.html", {"active": name, **page})

    view.__name__ = f"{name}_page"
    return view


domains = _page_view("domains")
scans = _page_view("scans")
reports = _page_view("reports")
audit = _page_view("audit")
