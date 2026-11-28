"""Security headers that Django 5.2 does not set on its own.

Django's ``SecurityMiddleware`` already sends HSTS (on HTTPS, see
``SECURE_HSTS_SECONDS``), ``X-Content-Type-Options: nosniff``,
``Referrer-Policy`` and ``Cross-Origin-Opener-Policy``; its
``XFrameOptionsMiddleware`` sends ``X-Frame-Options: DENY``. What is missing is
a Content-Security-Policy (built in only from Django 6.0), so it is added here.

The policy allows nothing but our own origin: no inline scripts or styles, no
third-party fonts, scripts or frames. Templates therefore keep all CSS in
``static/web/css`` and all script (if any is ever needed) in static files;
``tests/test_web_skeleton.py`` fails if a page carries an inline script or a
``style=`` attribute.
"""

from __future__ import annotations

from django.conf import settings

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


class SecurityHeadersMiddleware:
    """Add Content-Security-Policy and Permissions-Policy to every response.

    A view that sets its own policy keeps it. With ``DEBUG`` on, Django's own
    error pages (404/500 technical pages use inline styles and scripts) are
    left without a policy so they stay readable; every other response,
    including all responses in production, gets it.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if settings.DEBUG and response.status_code >= 400:
            return response
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        response.headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        return response
