import os
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings
from django.http import Http404, JsonResponse
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from .clientip import client_ip, trusted_hops

MAINTENANCE_HEARTBEAT_KEY = "ops:maintenance-last-run"


def healthz(request):
    # Normally answered by apps.core.middleware.HealthzMiddleware first.
    return JsonResponse({"status": "ok"})


def _browser_installed() -> bool:
    root = Path(os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/ms-playwright"))
    try:
        return any(p.name.startswith("chromium") for p in root.iterdir())
    except OSError:
        return False


def _check(fn):
    try:
        return fn()
    except Exception as exc:  # shown to staff only, type name only
        return f"error ({type(exc).__name__})"


def _database_ok():
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return "ok"


def _cache_ok():
    from django.core.cache import cache

    cache.set("ops:diag-probe", "1", timeout=10)
    return "ok" if cache.get("ops:diag-probe") == "1" else "not working"


def _workers():
    from mercuryward.celery import app

    replies = app.control.ping(timeout=2.0) or []
    return f"{len(replies)} answered" if replies else "none answered within 2 s"


def _maintenance_last_run():
    from django.core.cache import cache

    return cache.get(MAINTENANCE_HEARTBEAT_KEY) or "not yet (beat sends it every 15 minutes)"


@require_GET
@never_cache
def client_ip_diag(request):
    """Temporary deployment check page for staff (``DIAG_CLIENT_IP_ENABLED``).

    Shows the address headers of the viewer's **own** request, the address
    the rate limits would use, and a few deployment facts, so the operator
    can choose ``WEB_TRUSTED_PROXY_HOPS`` and check a deploy without access
    to the host's logs. Nothing here is logged or stored. While the setting
    is off, and for anyone who is not a logged-in staff user, the page does
    not exist (404, the same as any unknown URL).
    """
    if not getattr(settings, "DIAG_CLIENT_IP_ENABLED", False):
        raise Http404()
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated and user.is_staff):
        raise Http404()

    meta = request.META
    headers = [
        ("REMOTE_ADDR (the connection)", meta.get("REMOTE_ADDR", "")),
        ("X-Forwarded-For", meta.get("HTTP_X_FORWARDED_FOR", "")),
        ("X-Real-IP", meta.get("HTTP_X_REAL_IP", "")),
        ("X-Forwarded-Proto", meta.get("HTTP_X_FORWARDED_PROTO", "")),
        ("X-Forwarded-Host", meta.get("HTTP_X_FORWARDED_HOST", "")),
    ]
    result = [
        ("WEB_TRUSTED_PROXY_HOPS", str(trusted_hops())),
        ("client_ip() (used for rate limits)", client_ip(request)),
        ("Request seen as HTTPS", "yes" if request.is_secure() else "no"),
    ]
    deployment = [
        ("Image", os.environ.get("MW_IMAGE_VARIANT", "unknown")),
        ("Browser installed", "yes" if _browser_installed() else "no"),
        ("Browser checks (BROWSER_SCANS)", {
            "local": "local (in the worker)",
            "remote": "remote (browser service at "
                      f"{urlsplit(settings.BROWSER_REMOTE_URL).hostname or 'URL not set'}, "
                      f"token {'set' if settings.BROWSER_REMOTE_TOKEN else 'not set'})",
            "off": "off (not offered)",
        }.get(settings.BROWSER_SCANS, settings.BROWSER_SCANS)),
        ("DEBUG", "on" if settings.DEBUG else "off"),
        ("Active scans", "enabled" if settings.ACTIVE_SCANS_ENABLED else "disabled"),
        ("HTTPS redirect", "on" if settings.SECURE_SSL_REDIRECT else "off"),
        ("HSTS max-age", str(settings.SECURE_HSTS_SECONDS)),
        ("E-mail", ".".join(settings.EMAIL_BACKEND.rsplit(".", 2)[-2:])
         + (" (API key set)" if getattr(settings, "SENDGRID_API_KEY", "") else "")),
        ("Database", _check(_database_ok)),
        ("Redis cache", _check(_cache_ok)),
        ("Celery workers", _check(_workers)),
        ("Last housekeeping run (beat + worker)", _check(_maintenance_last_run)),
    ]
    return render(request, "core/client_ip_diag.html", {
        "headers": headers, "result": result, "deployment": deployment,
    })
