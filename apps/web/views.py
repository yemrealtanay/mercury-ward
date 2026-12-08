"""W-01 skeleton views: login/logout, the dashboard and the menu pages.

Domains are in :mod:`views_domains` (W-02), scans in :mod:`views_scans`
(W-03), reports in :mod:`views_reports` (W-04), the audit log in
:mod:`views_audit` (W-05). Every page except the login pages needs a
logged-in user.
"""

from __future__ import annotations

import logging

from django.contrib import admin
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import REDIRECT_FIELD_NAME
from django.contrib.auth import views as auth_views
from django.forms.utils import ErrorDict
from django.http import HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils.translation import gettext as _

from apps.core.clientip import client_ip

from . import throttle

logger = logging.getLogger("apps.web.auth")


LOCK_MESSAGES = {
    throttle.LOCKED_USER: "Too many failed attempts for this account. "
                          "Please try again in {minutes} minutes.",
    throttle.LOCKED_IP: "Too many failed login attempts from your network. "
                        "Please try again in {minutes} minutes.",
    throttle.UNAVAILABLE: "Login is temporarily unavailable. Please try again in a few minutes.",
}


class ThrottledLoginMixin:
    """Failed-login limits of :mod:`throttle` for a Django ``LoginView``.

    A locked attempt never reaches ``authenticate`` (the password is not
    checked at all) and gets a 429 (503 if the counter store is down).
    Passwords and usernames of failed attempts are never logged.
    """

    log_name = "web"

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")
        reason = throttle.lock_reason(username, client_ip(request))
        if reason:
            logger.warning("%s login refused: %s", self.log_name, reason)
            return self.locked_response(request, reason)
        return super().post(request, *args, **kwargs)

    def lock_message(self, reason: str) -> str:
        minutes = max(1, throttle.lockout_seconds() // 60)
        return LOCK_MESSAGES[reason].format(minutes=minutes)

    def locked_response(self, request, reason: str):
        message = self.lock_message(reason)
        # A bound form carrying only our message. Its errors are set by hand,
        # so it is never validated and ``authenticate`` is never called.
        form = self.get_form_class()(request, data=request.POST)
        form.cleaned_data = {}
        form._errors = ErrorDict()
        form.add_error(None, message)
        context = self.get_context_data(form=form, locked=True, lock_message=message)
        status = 503 if reason == throttle.UNAVAILABLE else 429
        return self.render_to_response(context, status=status)

    def form_valid(self, form):
        throttle.reset(form.data.get("username", ""))
        logger.info("%s login: user %s", self.log_name, form.get_user().get_username())
        return super().form_valid(form)

    def form_invalid(self, form):
        count = throttle.record_failure(form.data.get("username", ""),
                                        client_ip(self.request))
        logger.info("%s login failed (%d of %d allowed)", self.log_name, count,
                    throttle.max_failures())
        return super().form_invalid(form)


class LoginView(ThrottledLoginMixin, auth_views.LoginView):
    """Django's login view plus the failed-login limits in :mod:`throttle`.

    Django already rotates the session key on login and only follows a
    ``next`` URL on this site (``url_has_allowed_host_and_scheme``).
    """

    template_name = "web/login.html"
    redirect_authenticated_user = True

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.setdefault("locked", False)
        context["lockout_minutes"] = max(1, throttle.lockout_seconds() // 60)
        return context


class AdminLoginView(ThrottledLoginMixin, auth_views.LoginView):
    """``/admin/login/`` with the same failed-login limits as the web login (W-05).

    Mounted in ``mercuryward/urls.py`` before ``admin.site.urls``, so it
    replaces ``AdminSite.login``. It does what that method does (staff-only
    form, admin template and context, ``next`` defaulting to the admin index)
    and shares the per-username and per-IP counters with :class:`LoginView`.
    """

    log_name = "admin"
    template_name = "admin/login.html"
    authentication_form = AdminAuthenticationForm

    def dispatch(self, request, *args, **kwargs):
        if request.method == "GET" and admin.site.has_permission(request):
            return HttpResponseRedirect(reverse("admin:index", current_app=admin.site.name))
        return super().dispatch(request, *args, **kwargs)

    def get_default_redirect_url(self):
        return reverse("admin:index", current_app=admin.site.name)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(admin.site.each_context(self.request))
        context.update({
            "title": _("Log in"),
            "subtitle": None,
            "app_path": self.request.get_full_path(),
            "username": self.request.user.get_username(),
        })
        if (REDIRECT_FIELD_NAME not in self.request.GET
                and REDIRECT_FIELD_NAME not in self.request.POST):
            context[REDIRECT_FIELD_NAME] = reverse("admin:index", current_app=admin.site.name)
        return context


class LogoutView(auth_views.LogoutView):
    """POST only (Django 5): a link or an image on another site cannot log users out."""


def home(request):
    """Signed-in users go to their websites; everyone else gets the public check page.

    ``/`` is the address people type, so visitors land on the public check
    (``/check/``) instead of a sign-in form. The team signs in at ``/login/``.
    """
    if not request.user.is_authenticated:
        return HttpResponseRedirect(reverse("public:check"))
    # W-08: signed-in users start at their websites (one place to check them).
    return HttpResponseRedirect(reverse("web:domains"))


def severity_css(request):
    """The severity badge colours as a stylesheet, from :mod:`reports.severity`.

    The site's CSP allows no inline style, so the one scale is served as a
    same-origin stylesheet instead of being copied into ``app.css``. No login:
    it holds nothing but colours.
    """
    from reports.severity import severity_css as css

    response = HttpResponse(css(), content_type="text/css; charset=utf-8")
    response["Cache-Control"] = "public, max-age=3600"
    return response
