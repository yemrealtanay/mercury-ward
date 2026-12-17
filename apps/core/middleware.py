"""Middleware of the core app."""

from django.http import JsonResponse

HEALTHZ_PATH = "/healthz"


def _healthz_response(request):
    response = JsonResponse({"status": "ok"})
    response["Cache-Control"] = "no-store"
    return response


class HealthzMiddleware:
    """Answer ``GET /healthz`` before the host check.

    Railway's deploy health check calls the service from its own host name
    (``healthcheck.railway.app``) over plain HTTP. Answering here, first in
    ``MIDDLEWARE``, means the check needs no ``ALLOWED_HOSTS`` entry for that
    host, and no other page accepts that host. The answer is fixed and says
    nothing about the server; it only shows that the process serves requests.

    The response still passes through the same security-header middleware
    as every other page (HSTS on HTTPS, nosniff, Referrer-Policy,
    X-Frame-Options, CSP), so it stays clean under our own http-headers
    checks. ``SecurityMiddleware`` does not redirect it to HTTPS
    (``SECURE_REDIRECT_EXEMPT``).
    """

    def __init__(self, get_response):
        from django.middleware.clickjacking import XFrameOptionsMiddleware
        from django.middleware.security import SecurityMiddleware

        from apps.web.middleware import SecurityHeadersMiddleware

        self.get_response = get_response
        self.healthz = SecurityMiddleware(XFrameOptionsMiddleware(
            SecurityHeadersMiddleware(_healthz_response)))

    def __call__(self, request):
        if request.path_info == HEALTHZ_PATH and request.method in ("GET", "HEAD"):
            return self.healthz(request)
        return self.get_response(request)


# Second-level public suffixes under which a registrable domain has three
# labels (``mercuryward.co.uk``). Only used to derive the default list of
# ``WEB_REDIRECT_HOSTS``; anything else can be listed explicitly.
_SECOND_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.nz", "org.nz", "com.tr", "org.tr", "net.tr",
})


def _clean_host(value: str) -> str:
    """Lower-case host name without port or trailing dot; ``""`` if unusable."""
    host = str(value or "").strip().lower()
    if not host or host.startswith("["):  # IPv6 literals are never redirected
        return ""
    host = host.rsplit(":", 1)[0] if ":" in host else host
    host = host.rstrip(".")
    if not host or "*" in host or "/" in host or "@" in host:
        return ""
    return host


def _registrable_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) < 2 or all(label.isdigit() for label in labels):
        return ""
    keep = 3 if ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES else 2
    if len(labels) < keep:
        return ""
    return ".".join(labels[-keep:])


def canonical_redirect():
    """``(target base, frozenset of hosts)`` for the canonical-host redirect.

    The target is ``PUBLIC_SITE_URL`` as :func:`apps.public.links.checked_base`
    accepts it (https only, never a shared ``*.railway.app`` name); without a
    usable one the redirect is off (``("", frozenset())``). The hosts are
    ``WEB_REDIRECT_HOSTS`` or, when that is empty, the root domain of
    ``PUBLIC_SITE_URL`` and its ``www.`` name. The target's own host is never
    in the set, so the redirect cannot loop.
    """
    from urllib.parse import urlsplit

    from django.conf import settings

    from apps.public.links import checked_base

    base = checked_base(getattr(settings, "PUBLIC_SITE_URL", ""))
    if not base:
        return "", frozenset()
    own = (urlsplit(base).hostname or "").lower()
    configured = getattr(settings, "WEB_REDIRECT_HOSTS", None) or []
    if configured:
        hosts = {_clean_host(h) for h in configured}
    else:
        root = _registrable_domain(own)
        hosts = {root, "www." + root} if root else set()
    hosts.discard("")
    hosts.discard(own)
    return base, frozenset(hosts)


class CanonicalHostRedirectMiddleware:
    """Send our other public names (``www.``, the bare domain) to ``PUBLIC_SITE_URL``.

    It runs first in ``MIDDLEWARE``, before ``SecurityMiddleware``, whose SSL
    redirect calls ``request.get_host()`` and so answers 400 for any host that
    is not in ``ALLOWED_HOSTS``. It never calls ``get_host()`` itself: it reads
    the raw ``Host`` header, drops the port and compares it exactly with the
    redirect list. A listed host gets a 301 to ``PUBLIC_SITE_URL`` plus the
    request's path and query; the target host comes only from the setting,
    never from the request, so this is no open redirect. Every other host
    passes through unchanged and is still checked against ``ALLOWED_HOSTS``.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        host = _clean_host(request.META.get("HTTP_HOST", ""))
        if host:
            base, hosts = canonical_redirect()
            if host in hosts:
                from django.http import HttpResponsePermanentRedirect

                return HttpResponsePermanentRedirect(base + request.get_full_path())
        return self.get_response(request)
