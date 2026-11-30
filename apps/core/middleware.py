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
