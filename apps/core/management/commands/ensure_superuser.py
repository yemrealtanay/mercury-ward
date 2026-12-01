"""Create the first staff account from environment variables, once.

For hosts where nobody has a shell (Railway, docs/deploy-railway.md): the
pre-deploy step runs this command. When ``DJANGO_SUPERUSER_USERNAME`` and
``DJANGO_SUPERUSER_PASSWORD`` are set (Django's own names, as used by
``createsuperuser --noinput``) and no account with that username exists, a
superuser is created. An existing account is never changed, so the password
cannot be reset this way. Without the variables it does nothing. The
password is never printed or logged. Remove the variables after the first
login.
"""

import os

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Create a superuser from DJANGO_SUPERUSER_* variables if it does not exist yet."

    def handle(self, *args, **options):
        username = os.environ.get("DJANGO_SUPERUSER_USERNAME", "").strip()
        password = os.environ.get("DJANGO_SUPERUSER_PASSWORD", "")
        email = os.environ.get("DJANGO_SUPERUSER_EMAIL", "").strip()
        if not username and not password:
            self.stdout.write("ensure_superuser: no DJANGO_SUPERUSER_* variables, nothing to do.")
            return
        if not username or not password:
            raise CommandError("Set both DJANGO_SUPERUSER_USERNAME and DJANGO_SUPERUSER_PASSWORD.")

        users = get_user_model()
        if users.objects.filter(**{users.USERNAME_FIELD: username}).exists():
            self.stdout.write("ensure_superuser: the account already exists, left unchanged. "
                              "Remove the DJANGO_SUPERUSER_* variables.")
            return
        candidate = users(**{users.USERNAME_FIELD: username}, email=email)
        try:
            validate_password(password, user=candidate)
        except ValidationError as exc:
            raise CommandError("DJANGO_SUPERUSER_PASSWORD is too weak: " + " ".join(exc.messages))
        users.objects.create_superuser(**{users.USERNAME_FIELD: username},
                                       email=email, password=password)
        self.stdout.write("ensure_superuser: superuser created. Log in, then remove the "
                          "DJANGO_SUPERUSER_* variables.")
