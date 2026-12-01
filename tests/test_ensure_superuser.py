import os
from io import StringIO
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.test import TestCase

STRONG = "Plain-Horse-Battery-71-Staple"


def run(**env):
    out = StringIO()
    clean = {k: "" for k in ("DJANGO_SUPERUSER_USERNAME", "DJANGO_SUPERUSER_PASSWORD",
                             "DJANGO_SUPERUSER_EMAIL")}
    with mock.patch.dict(os.environ, {**clean, **env}):
        call_command("ensure_superuser", stdout=out)
    return out.getvalue()


class EnsureSuperuserTests(TestCase):
    def test_nothing_without_variables(self):
        self.assertIn("nothing to do", run())
        self.assertEqual(get_user_model().objects.count(), 0)

    def test_creates_a_superuser_once(self):
        output = run(DJANGO_SUPERUSER_USERNAME="iceberg-admin", DJANGO_SUPERUSER_PASSWORD=STRONG,
                     DJANGO_SUPERUSER_EMAIL="admin@example.com")
        self.assertIn("superuser created", output)
        self.assertNotIn(STRONG, output)
        user = get_user_model().objects.get(username="iceberg-admin")
        self.assertTrue(user.is_superuser and user.is_staff)
        self.assertTrue(user.check_password(STRONG))

    def test_existing_account_is_never_changed(self):
        user = get_user_model().objects.create_user("iceberg-admin", password="original-Pass-123")
        output = run(DJANGO_SUPERUSER_USERNAME="iceberg-admin", DJANGO_SUPERUSER_PASSWORD=STRONG)
        self.assertIn("left unchanged", output)
        user.refresh_from_db()
        self.assertTrue(user.check_password("original-Pass-123"))
        self.assertFalse(user.is_superuser)

    def test_only_one_variable_is_an_error(self):
        with self.assertRaises(CommandError):
            run(DJANGO_SUPERUSER_USERNAME="iceberg-admin")

    def test_weak_password_is_refused(self):
        with self.assertRaisesMessage(CommandError, "too weak"):
            run(DJANGO_SUPERUSER_USERNAME="iceberg-admin", DJANGO_SUPERUSER_PASSWORD="password")
        self.assertEqual(get_user_model().objects.count(), 0)
