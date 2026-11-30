"""Deploy checks for the public check (``manage.py check --deploy``).

The predeploy step runs ``check --deploy --fail-level WARNING``
(``docker/start.sh``), so an error here stops a release.
"""

from __future__ import annotations

from django.conf import settings
from django.core.checks import Error, Tags, register

E001 = "public.E001"


@register(Tags.security, deploy=True)
def check_email_confirmation(app_configs=None, **kwargs):
    """With DEBUG off, the double opt-in e-mail must stay on.

    Without it anybody could make the service send result e-mails to any
    address and start checks of any site in someone else's name.
    """
    if settings.DEBUG or getattr(settings, "PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION", True):
        return []
    return [Error(
        "PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION is False while DEBUG is False.",
        hint=("The public check must confirm the e-mail address before any check starts. "
              "Remove the variable or set PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=True; "
              "turn it off only for local development with DEBUG=True."),
        id=E001,
    )]
